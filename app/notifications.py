from __future__ import annotations

import html
import json
import smtplib
import socket
import struct
import time
from dataclasses import dataclass
from email.message import EmailMessage
from typing import Any

import httpx

from app.crypto import SecretVault
from app.db import Database


class NotificationError(RuntimeError):
    """Errore durante l'invio di una notifica."""


@dataclass(frozen=True)
class JobNotificationEvent:
    job_name: str
    repository_name: str
    status: str  # "success" | "failed"
    trigger_type: str
    duration_sec: float
    snapshot_id: str | None
    containers_count: int
    summary: str
    log_tail: str = ""


def should_notify(notify_on: str, status: str) -> bool:
    mode = (notify_on or "always").strip().lower()
    if mode == "never":
        return False
    if mode == "failure":
        return status == "failed"
    if mode == "success":
        return status == "success"
    return True


# ---- ASN.1 / BER Minimal Encoder for SNMPv2c Trap ----
def _ber_len(length: int) -> bytes:
    if length < 0x80:
        return bytes([length])
    encoded = length.to_bytes((length.bit_length() + 7) // 8, "big")
    return bytes([0x80 | len(encoded)]) + encoded


def _ber_tlv(tag: int, value: bytes) -> bytes:
    return bytes([tag]) + _ber_len(len(value)) + value


def _ber_int(value: int, tag: int = 0x02) -> bytes:
    if value == 0:
        return _ber_tlv(tag, b"\x00")
    byte_len = max(1, (value.bit_length() + 8) // 8)
    raw = value.to_bytes(byte_len, "big", signed=True)
    # Trim redundant leading 0x00 / 0xFF while preserving sign bit
    while len(raw) > 1 and (
        (raw[0] == 0x00 and (raw[1] & 0x80) == 0)
        or (raw[0] == 0xFF and (raw[1] & 0x80) != 0)
    ):
        raw = raw[1:]
    return _ber_tlv(tag, raw)


def _ber_timeticks(ticks: int) -> bytes:
    ticks = max(0, int(ticks)) & 0xFFFFFFFF
    byte_len = max(1, (ticks.bit_length() + 7) // 8)
    raw = ticks.to_bytes(byte_len, "big", signed=False)
    if raw[0] & 0x80:
        raw = b"\x00" + raw
    return _ber_tlv(0x43, raw)


def _ber_octet_str(text: str) -> bytes:
    return _ber_tlv(0x04, text.encode("utf-8", errors="replace"))


def _ber_oid(oid: str) -> bytes:
    parts = [int(p) for p in oid.strip(".").split(".") if p]
    if len(parts) < 2:
        raise ValueError(f"OID non valido: {oid}")
    out = bytearray([40 * parts[0] + parts[1]])
    for sub in parts[2:]:
        if sub == 0:
            out.append(0)
            continue
        chunks: list[int] = []
        val = sub
        while val > 0:
            chunks.append(val & 0x7F)
            val >>= 7
        chunks.reverse()
        for idx, c in enumerate(chunks):
            out.append(c | 0x80 if idx < len(chunks) - 1 else c)
    return _ber_tlv(0x06, bytes(out))


def _ber_seq(items: list[bytes], tag: int = 0x30) -> bytes:
    return _ber_tlv(tag, b"".join(items))


def build_snmpv2_trap_packet(
    *,
    community: str,
    enterprise_oid: str,
    event: JobNotificationEvent,
    uptime_ticks: int | None = None,
) -> bytes:
    """Costruisce un pacchetto SNMPv2c Trap (RFC 3416) senza dipendenze esterne."""
    base_oid = enterprise_oid.strip().strip(".") or "1.3.6.1.4.1.99999.1"
    trap_oid = f"{base_oid}.1" if event.status == "success" else f"{base_oid}.2"
    ticks = uptime_ticks if uptime_ticks is not None else int(time.monotonic() * 100)
    request_id = int(time.time() * 1000) & 0x7FFFFFFF

    varbinds = [
        _ber_seq([_ber_oid("1.3.6.1.2.1.1.3.0"), _ber_timeticks(ticks)]),
        _ber_seq([_ber_oid("1.3.6.1.6.3.1.1.4.1.0"), _ber_oid(trap_oid)]),
        _ber_seq([_ber_oid(f"{base_oid}.10.1"), _ber_octet_str(event.job_name)]),
        _ber_seq([_ber_oid(f"{base_oid}.10.2"), _ber_octet_str(event.status)]),
        _ber_seq([_ber_oid(f"{base_oid}.10.3"), _ber_octet_str(event.repository_name)]),
        _ber_seq([_ber_oid(f"{base_oid}.10.4"), _ber_octet_str(event.snapshot_id or "none")]),
        _ber_seq([_ber_oid(f"{base_oid}.10.5"), _ber_int(int(round(event.duration_sec)))]),
        _ber_seq([_ber_oid(f"{base_oid}.10.6"), _ber_octet_str(event.summary[:512])]),
    ]
    pdu = _ber_seq(
        [
            _ber_int(request_id),
            _ber_int(0),  # error-status
            _ber_int(0),  # error-index
            _ber_seq(varbinds),
        ],
        tag=0xA7,  # SNMPv2-Trap-PDU
    )
    return _ber_seq(
        [
            _ber_int(1),  # SNMPv2c (version = 1)
            _ber_octet_str(community or "public"),
            pdu,
        ]
    )


def build_zabbix_trapper_packet(
    *,
    target_host: str,
    item_key: str,
    event: JobNotificationEvent,
) -> bytes:
    """Costruisce un frame Zabbix Sender/Trapper (ZBXD\\x01)."""
    payload_value = json.dumps(
        {
            "job": event.job_name,
            "repository": event.repository_name,
            "status": event.status,
            "ok": event.status == "success",
            "trigger": event.trigger_type,
            "duration_sec": round(event.duration_sec, 2),
            "snapshot_id": event.snapshot_id,
            "containers_count": event.containers_count,
            "summary": event.summary,
        },
        ensure_ascii=False,
    )
    body = json.dumps(
        {
            "request": "sender data",
            "data": [
                {
                    "host": target_host.strip() or "lanterna",
                    "key": item_key.strip() or "lanterna.backup.status",
                    "value": payload_value,
                }
            ],
        },
        ensure_ascii=False,
    ).encode("utf-8")
    return b"ZBXD\x01" + struct.pack("<Q", len(body)) + body


def _recv_exact(sock: socket.socket, size: int) -> bytes:
    buf = bytearray()
    while len(buf) < size:
        chunk = sock.recv(size - len(buf))
        if not chunk:
            break
        buf.extend(chunk)
    return bytes(buf)


class NotificationService:
    def __init__(self, db: Database, vault: SecretVault) -> None:
        self.db = db
        self.vault = vault

    def _get_smtp_password(self, cfg: dict[str, Any]) -> str:
        enc = cfg.get("smtp_password_enc") or ""
        if not enc:
            return ""
        return self.vault.decrypt(enc)

    def send_smtp(self, cfg: dict[str, Any], event: JobNotificationEvent) -> None:
        host = (cfg.get("smtp_host") or "").strip()
        from_addr = (cfg.get("smtp_from") or "").strip()
        to_raw = (cfg.get("smtp_to") or "").strip()
        if not host or not from_addr or not to_raw:
            raise NotificationError("Configurazione SMTP incompleta (host, mittente e destinatari obbligatori).")

        recipients = [addr.strip() for addr in to_raw.split(",") if addr.strip()]
        if not recipients:
            raise NotificationError("Nessun destinatario SMTP valido specificato.")

        port = int(cfg.get("smtp_port") or 587)
        security = (cfg.get("smtp_security") or "starttls").strip().lower()
        username = (cfg.get("smtp_user") or "").strip()
        password = self._get_smtp_password(cfg)

        status_label = "SUCCESSO" if event.status == "success" else "ERRORE"
        msg = EmailMessage()
        msg["Subject"] = f"[Lanterna] Backup {status_label}: {event.job_name}"
        msg["From"] = from_addr
        msg["To"] = ", ".join(recipients)
        msg.set_content(
            "\n".join(
                [
                    f"Esito Job di Backup Lanterna: {status_label}",
                    "",
                    f"Job:          {event.job_name}",
                    f"Repository:   {event.repository_name}",
                    f"Trigger:      {event.trigger_type}",
                    f"Durata:       {event.duration_sec:.2f}s",
                    f"Container:    {event.containers_count}",
                    f"Snapshot ID:  {event.snapshot_id or '—'}",
                    f"Riepilogo:    {event.summary}",
                    "",
                    "Ultime righe di log:",
                    "----------------------------------------",
                    event.log_tail or "(nessun dettaglio disponibile)",
                ]
            )
        )

        try:
            if security == "ssl":
                with smtplib.SMTP_SSL(host, port, timeout=15) as server:
                    if username:
                        server.login(username, password)
                    server.send_message(msg)
            else:
                with smtplib.SMTP(host, port, timeout=15) as server:
                    server.ehlo()
                    if security == "starttls":
                        server.starttls()
                        server.ehlo()
                    if username:
                        server.login(username, password)
                    server.send_message(msg)
        except Exception as exc:
            raise NotificationError(f"Invio SMTP fallito: {exc}") from exc

    def send_snmp_trap(self, cfg: dict[str, Any], event: JobNotificationEvent) -> None:
        host = (cfg.get("snmp_host") or "").strip()
        if not host:
            raise NotificationError("Host destinatario SNMP Trap mancante.")
        port = int(cfg.get("snmp_port") or 162)
        community = (cfg.get("snmp_community") or "public").strip()
        enterprise_oid = (cfg.get("snmp_enterprise_oid") or "1.3.6.1.4.1.99999.1").strip()

        try:
            packet = build_snmpv2_trap_packet(
                community=community,
                enterprise_oid=enterprise_oid,
                event=event,
            )
            infos = socket.getaddrinfo(host, port, type=socket.SOCK_DGRAM)
            family, socktype, proto, _, sockaddr = infos[0]
            with socket.socket(family, socktype, proto) as sock:
                sock.settimeout(5)
                sock.sendto(packet, sockaddr)
        except Exception as exc:
            raise NotificationError(f"Invio SNMP Trap fallito: {exc}") from exc

    def send_zabbix_trap(self, cfg: dict[str, Any], event: JobNotificationEvent) -> None:
        host = (cfg.get("zabbix_host") or "").strip()
        if not host:
            raise NotificationError("Host Zabbix Server/Proxy mancante.")
        port = int(cfg.get("zabbix_port") or 10051)
        target_host = (cfg.get("zabbix_target_host") or "lanterna").strip()
        item_key = (cfg.get("zabbix_item_key") or "lanterna.backup.status").strip()

        packet = build_zabbix_trapper_packet(
            target_host=target_host,
            item_key=item_key,
            event=event,
        )
        try:
            with socket.create_connection((host, port), timeout=10) as sock:
                sock.sendall(packet)
                header = _recv_exact(sock, 13)
                if len(header) < 13 or not header.startswith(b"ZBXD"):
                    raise NotificationError("Risposta non valida dal server Zabbix.")
                resp_len = struct.unpack("<Q", header[5:13])[0]
                resp_raw = _recv_exact(sock, min(resp_len, 65536))
                resp_data = json.loads(resp_raw.decode("utf-8", errors="replace"))
                if resp_data.get("response") != "success":
                    raise NotificationError(f"Zabbix ha rifiutato il trap: {resp_data}")
        except NotificationError:
            raise
        except Exception as exc:
            raise NotificationError(f"Invio Zabbix Trapper fallito: {exc}") from exc

    def send_discord(self, cfg: dict[str, Any], event: JobNotificationEvent) -> None:
        webhook_enc = cfg.get("discord_webhook_enc", "")
        webhook_url = self.vault.decrypt(webhook_enc).strip() if webhook_enc else ""
        if not webhook_url:
            raise NotificationError("URL Webhook Discord mancante.")
        if not webhook_url.startswith(("http://", "https://")):
            raise NotificationError("URL Webhook Discord non valido.")

        is_ok = event.status == "success"
        payload = {
            "username": "Lanterna Backup",
            "embeds": [
                {
                    "title": f"{'✅ Backup OK' if is_ok else '❌ Backup FALLITO'}: {event.job_name}",
                    "description": event.summary[:1800],
                    "color": 0x16A34A if is_ok else 0xDC2626,
                    "fields": [
                        {"name": "Repository", "value": event.repository_name, "inline": True},
                        {"name": "Trigger", "value": event.trigger_type, "inline": True},
                        {"name": "Durata", "value": f"{event.duration_sec:.2f}s", "inline": True},
                        {"name": "Snapshot", "value": f"`{event.snapshot_id or '—'}`", "inline": True},
                        {"name": "Container", "value": str(event.containers_count), "inline": True},
                    ],
                }
            ],
        }
        try:
            with httpx.Client(timeout=10) as client:
                resp = client.post(webhook_url, json=payload)
                if resp.status_code >= 400:
                    raise NotificationError(f"Discord HTTP {resp.status_code}: {resp.text[:300]}")
        except NotificationError:
            raise
        except Exception as exc:
            raise NotificationError(f"Invio Discord fallito: {exc}") from exc

    def send_telegram(self, cfg: dict[str, Any], event: JobNotificationEvent) -> None:
        token_enc = cfg.get("telegram_bot_token_enc", "")
        bot_token = self.vault.decrypt(token_enc).strip() if token_enc else ""
        chat_id = (cfg.get("telegram_chat_id") or "").strip()
        if not bot_token or not chat_id:
            raise NotificationError("Bot Token o Chat ID Telegram mancanti.")

        is_ok = event.status == "success"
        icon = "✅" if is_ok else "❌"
        status_label = "COMPLETATO" if is_ok else "FALLITO"
        lines = [
            f"<b>{icon} Lanterna — Backup {status_label}</b>",
            f"<b>Job:</b> {html.escape(event.job_name)}",
            f"<b>Repository:</b> {html.escape(event.repository_name)}",
            f"<b>Trigger:</b> {html.escape(event.trigger_type)} | <b>Durata:</b> {event.duration_sec:.2f}s",
            f"<b>Snapshot:</b> <code>{html.escape(event.snapshot_id or '—')}</code> | <b>Container:</b> {event.containers_count}",
            f"<b>Dettaglio:</b> {html.escape(event.summary)}",
        ]
        if not is_ok and event.log_tail:
            tail = html.escape(event.log_tail[-900:])
            lines.append(f"<pre>{tail}</pre>")

        api_url = f"https://api.telegram.org/bot{bot_token}/sendMessage"
        try:
            with httpx.Client(timeout=10) as client:
                resp = client.post(
                    api_url,
                    json={
                        "chat_id": chat_id,
                        "text": "\n".join(lines),
                        "parse_mode": "HTML",
                        "disable_web_page_preview": True,
                    },
                )
                if resp.status_code >= 400:
                    raise NotificationError(f"Telegram HTTP {resp.status_code}: {resp.text[:300]}")
        except NotificationError:
            raise
        except Exception as exc:
            raise NotificationError(f"Invio Telegram fallito: {exc}") from exc

    def notify_job_result(self, event: JobNotificationEvent) -> list[str]:
        cfg = self.db.get_notification_settings()
        notes: list[str] = []

        if cfg.get("smtp_enabled") and should_notify(cfg.get("smtp_notify_on", "always"), event.status):
            try:
                self.send_smtp(cfg, event)
                notes.append(f"[Notifiche] Email SMTP inviata a {cfg.get('smtp_to')}.")
            except Exception as exc:
                notes.append(f"[Notifiche][ERRORE] {exc}")

        if cfg.get("snmp_enabled") and should_notify(cfg.get("snmp_notify_on", "always"), event.status):
            try:
                self.send_snmp_trap(cfg, event)
                notes.append(f"[Notifiche] SNMP Trap v2c inviato a {cfg.get('snmp_host')}:{cfg.get('snmp_port')}.")
            except Exception as exc:
                notes.append(f"[Notifiche][ERRORE] {exc}")

        if cfg.get("zabbix_enabled") and should_notify(cfg.get("zabbix_notify_on", "always"), event.status):
            try:
                self.send_zabbix_trap(cfg, event)
                notes.append(
                    f"[Notifiche] Zabbix Trap inviato a {cfg.get('zabbix_host')}:{cfg.get('zabbix_port')} "
                    f"(host={cfg.get('zabbix_target_host')}, key={cfg.get('zabbix_item_key')})."
                )
            except Exception as exc:
                notes.append(f"[Notifiche][ERRORE] {exc}")

        if cfg.get("discord_enabled") and should_notify(cfg.get("discord_notify_on", "always"), event.status):
            try:
                self.send_discord(cfg, event)
                notes.append("[Notifiche] Messaggio Discord Webhook inviato.")
            except Exception as exc:
                notes.append(f"[Notifiche][ERRORE] {exc}")

        if cfg.get("telegram_enabled") and should_notify(cfg.get("telegram_notify_on", "always"), event.status):
            try:
                self.send_telegram(cfg, event)
                notes.append(f"[Notifiche] Messaggio Telegram inviato a chat {cfg.get('telegram_chat_id')}.")
            except Exception as exc:
                notes.append(f"[Notifiche][ERRORE] {exc}")

        return notes

    def send_test(self, channel: str) -> str:
        cfg = self.db.get_notification_settings()
        test_event = JobNotificationEvent(
            job_name="test-notifica-lanterna",
            repository_name="test-repository",
            status="success",
            trigger_type="test",
            duration_sec=1.23,
            snapshot_id="test1234",
            containers_count=1,
            summary="Messaggio di test inviato da Lanterna per verificare la configurazione.",
            log_tail="[Lanterna] Test connettività notifiche completato con successo.",
        )
        ch = channel.strip().lower()
        if ch == "smtp":
            self.send_smtp(cfg, test_event)
            return f"Email di test inviata a {cfg.get('smtp_to')}."
        if ch == "snmp":
            self.send_snmp_trap(cfg, test_event)
            return f"SNMP Trap v2c di test inviato a {cfg.get('snmp_host')}:{cfg.get('snmp_port')}."
        if ch == "zabbix":
            self.send_zabbix_trap(cfg, test_event)
            return f"Zabbix Trap di test inviato a {cfg.get('zabbix_host')}:{cfg.get('zabbix_port')}."
        if ch == "discord":
            self.send_discord(cfg, test_event)
            return "Messaggio di test inviato su Discord Webhook."
        if ch == "telegram":
            self.send_telegram(cfg, test_event)
            return f"Messaggio di test Telegram inviato a chat {cfg.get('telegram_chat_id')}."
        raise NotificationError(f"Canale notifica sconosciuto: {channel}")
