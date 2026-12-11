"""Page text for the sign-in pages, in English and Spanish (atoloan-ui offers both)."""

COPY = {
    "en": {
        "title": "Sign in to Atoloans",
        "email_lead": "Enter your email and we'll send you a 6-digit code. No password needed.",
        "email_label": "Email",
        "send_code": "Send code",
        "code_title": "Check your email",
        "code_lead": "We sent a 6-digit code to {email}. It expires in 10 minutes.",
        "code_label": "6-digit code",
        "verify": "Sign in",
        "different_email": "Use a different email",
        "switch_language": "Español",
        "bad_email": "Enter a valid email address.",
        "bad_code": "Enter the 6 digits from the email.",
        "wrong_code": "That code isn't right. Check the email and try again.",
        "expired_code": "That code has expired or was already used. Request a new one.",
        "rate_limited": "Too many codes requested for this email. Try again in an hour.",
        "send_failed": "We couldn't send the code. Please try again.",
        "captcha_failed": "We couldn't confirm you're a person. Please try again.",
        "locked": "Too many wrong codes for this email. Try again tomorrow.",
        "expired_title": "This sign-in link has expired",
        "expired_lead": "Go back to the Atoloans page you came from and sign in again.",
        "unavailable_title": "Sign-in is unavailable right now",
        "unavailable_lead": "Please try again in a few minutes.",
        "error_title": "Something went wrong signing you in",
        "error_lead": "Go back to the Atoloans page you came from and try again.",
        "signed_out_title": "You're signed out",
        "signed_out_lead": "You can close this page.",
        "dealer_title": "Sign in to Dealer Hub",
        "dealer_lead": "Use the email and password for your dealership account.",
        "password_label": "Password",
        "sign_in": "Sign in",
        "wrong_password": "That email and password don't match an active account.",
        "dealer_throttled": "Too many failed sign-ins. Wait 15 minutes and try again.",
    },
    "es": {
        "title": "Inicia sesión en Atoloans",
        "email_lead": "Ingresa tu correo y te enviaremos un código de 6 dígitos. No necesitas contraseña.",
        "email_label": "Correo electrónico",
        "send_code": "Enviar código",
        "code_title": "Revisa tu correo",
        "code_lead": "Enviamos un código de 6 dígitos a {email}. Vence en 10 minutos.",
        "code_label": "Código de 6 dígitos",
        "verify": "Iniciar sesión",
        "different_email": "Usar otro correo",
        "switch_language": "English",
        "bad_email": "Ingresa un correo válido.",
        "bad_code": "Ingresa los 6 dígitos del correo.",
        "wrong_code": "Ese código no es correcto. Revisa el correo e inténtalo de nuevo.",
        "expired_code": "Ese código venció o ya se usó. Solicita uno nuevo.",
        "rate_limited": "Se pidieron demasiados códigos para este correo. Inténtalo en una hora.",
        "send_failed": "No pudimos enviar el código. Inténtalo de nuevo.",
        "captcha_failed": "No pudimos confirmar que eres una persona. Inténtalo de nuevo.",
        "locked": "Demasiados códigos incorrectos para este correo. Inténtalo mañana.",
        "expired_title": "Este enlace de acceso venció",
        "expired_lead": "Vuelve a la página de Atoloans de donde viniste e inicia sesión de nuevo.",
        "unavailable_title": "El acceso no está disponible ahora",
        "unavailable_lead": "Inténtalo de nuevo en unos minutos.",
        "error_title": "Algo salió mal al iniciar sesión",
        "error_lead": "Vuelve a la página de Atoloans de donde viniste e inténtalo de nuevo.",
        "signed_out_title": "Cerraste sesión",
        "signed_out_lead": "Puedes cerrar esta página.",
        "dealer_title": "Inicia sesión en Dealer Hub",
        "dealer_lead": "Usa el correo y la contraseña de la cuenta de tu concesionario.",
        "password_label": "Contraseña",
        "sign_in": "Iniciar sesión",
        "wrong_password": "Ese correo y contraseña no coinciden con una cuenta activa.",
        "dealer_throttled": "Demasiados intentos fallidos. Espera 15 minutos e inténtalo de nuevo.",
    },
}

LANGUAGES = tuple(COPY)


def pick_language(*candidates: str | None) -> str:
    """The first supported language among explicit choices, OIDC ui_locales and
    Accept-Language values (e.g. "es-MX,es;q=0.9"); English otherwise."""
    for candidate in candidates:
        for part in (candidate or "").replace(" ", ",").split(","):
            code = part.split(";")[0].split("-")[0].strip().lower()
            if code in COPY:
                return code
    return "en"
