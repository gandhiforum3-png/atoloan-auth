"""
Sign-in emails via AWS SES. Local dev (no APP_ENV, no sender) logs instead; a
deployed env without a sender refuses rather than skipping.
"""
import logging

import boto3

from app.core.config import get_settings

logger = logging.getLogger(__name__)

_LOGIN_CODE = {
    "en": (
        "Your Atoloans sign-in code",
        "Your Atoloans sign-in code is {code}.\n\nIt expires in 10 minutes. "
        "If you didn't request this, ignore this email — no one can sign in without the code.",
    ),
    "es": (
        "Tu código de acceso de Atoloans",
        "Tu código de acceso de Atoloans es {code}.\n\nVence en 10 minutos. "
        "Si no lo solicitaste, ignora este correo: nadie puede entrar sin el código.",
    ),
}

_DISABLED = {
    "en": (
        "Your Atoloans account is disabled",
        "We received a sign-in request for this email address, but the account is disabled, "
        "so no code was sent.\n\nIf you think this is a mistake, contact Atoloans support. "
        "If you didn't try to sign in, you can ignore this email.",
    ),
    "es": (
        "Tu cuenta de Atoloans está desactivada",
        "Recibimos una solicitud de acceso para este correo, pero la cuenta está desactivada, "
        "así que no enviamos un código.\n\nSi crees que es un error, comunícate con el soporte de Atoloans. "
        "Si no intentaste entrar, puedes ignorar este correo.",
    ),
}


_PASSKEY_CODE = {
    "en": (
        "Your Atoloans Dealer Hub passkey setup code",
        "Your code to set up a passkey for Atoloans Dealer Hub is {code}.\n\nIt expires in 10 minutes. "
        "If you didn't just sign in to Dealer Hub, change your password and tell your dealership's owner.",
    ),
    "es": (
        "Tu código para configurar una llave de acceso en Atoloans Dealer Hub",
        "Tu código para configurar una llave de acceso en Atoloans Dealer Hub es {code}.\n\nVence en 10 minutos. "
        "Si no acabas de iniciar sesión en Dealer Hub, cambia tu contraseña y avisa al dueño de tu concesionario.",
    ),
}

_RESET = {
    "en": (
        "Reset your Atoloans Dealer Hub password",
        "Someone asked to reset the password for this email on Atoloans Dealer Hub.\n\n"
        "Choose a new password here (the link works once, for 30 minutes):\n{link}\n\n"
        "If it wasn't you, ignore this email: your password stays the same.",
    ),
    "es": (
        "Restablece tu contraseña de Atoloans Dealer Hub",
        "Alguien pidió restablecer la contraseña de este correo en Atoloans Dealer Hub.\n\n"
        "Elige una contraseña nueva aquí (el enlace funciona una vez, durante 30 minutos):\n{link}\n\n"
        "Si no fuiste tú, ignora este correo: tu contraseña no cambia.",
    ),
}


_STAFF_INVITE = {
    "en": (
        "Your Atoloans staff sign-in",
        "Hi {name},\n\nYou've been given access to the Atoloans staff admin site. "
        "Choose your password and create your passkey here (the link works once, for {hours} hours):\n{link}\n\n"
        "You'll sign in with both. Keep the passkey on a device only you use, such as your phone, or on a security key.\n"
        "If you weren't expecting this, ignore this email.",
    ),
    "es": (
        "Tu acceso de personal de Atoloans",
        "Hola {name}:\n\nTe dieron acceso al sitio de administración del personal de Atoloans. "
        "Elige tu contraseña y crea tu llave de acceso aquí (el enlace funciona una vez, durante {hours} horas):\n{link}\n\n"
        "Iniciarás sesión con ambas. Guarda la llave en un dispositivo que solo uses tú, como tu teléfono, o en una llave de seguridad.\n"
        "Si no lo esperabas, ignora este correo.",
    ),
}


def _send(to: str, subject: str, body: str, dev_note: str) -> None:
    settings = get_settings()
    if not settings.ses_from_email:
        if settings.is_local:
            logger.warning("DEV email for %s: %s", to, dev_note)
            return
        raise RuntimeError("SES_FROM_EMAIL is not set")
    boto3.client("sesv2", region_name=settings.aws_region).send_email(
        FromEmailAddress=settings.ses_from_email,
        Destination={"ToAddresses": [to]},
        Content={
            "Simple": {
                "Subject": {"Data": subject, "Charset": "UTF-8"},
                "Body": {"Text": {"Data": body, "Charset": "UTF-8"}},
            }
        },
    )


def send_login_code(to: str, code: str, language: str) -> None:
    subject, body = _LOGIN_CODE.get(language, _LOGIN_CODE["en"])
    _send(to, subject, body.format(code=code), f"sign-in code {code}")


def send_passkey_code(to: str, code: str, language: str) -> None:
    subject, body = _PASSKEY_CODE.get(language, _PASSKEY_CODE["en"])
    _send(to, subject, body.format(code=code), f"passkey setup code {code}")


def send_reset_link(to: str, link: str, language: str) -> None:
    subject, body = _RESET.get(language, _RESET["en"])
    _send(to, subject, body.format(link=link), f"password reset link {link}")


def send_staff_invite(to: str, name: str, link: str, hours: int, language: str = "en") -> None:
    subject, body = _STAFF_INVITE.get(language, _STAFF_INVITE["en"])
    _send(to, subject, body.format(name=name, link=link, hours=hours), f"staff invite link {link}")


def send_disabled_notice(to: str, language: str) -> None:
    """Sent instead of a code for disabled accounts: same SES round trip as a
    code (no timing tell), and the customer learns why they can't sign in."""
    subject, body = _DISABLED.get(language, _DISABLED["en"])
    _send(to, subject, body, "account disabled notice")
