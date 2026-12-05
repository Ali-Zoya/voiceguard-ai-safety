import re
from typing import Any

_WORD_TO_DIGIT = {
    "zero": "0",
    "oh": "0",
    "one": "1",
    "two": "2",
    "three": "3",
    "four": "4",
    "five": "5",
    "six": "6",
    "seven": "7",
    "eight": "8",
    "nine": "9",
}

SPOKEN_DIGITS_RE = re.compile(
    r"\b(?:zero|oh|one|two|three|four|five|six|seven|eight|nine)"
    r"(?:\s+(?:zero|oh|one|two|three|four|five|six|seven|eight|nine)){3,}\b",
    re.IGNORECASE,
)

CARD_CANDIDATE_RE = re.compile(r"(?<![\d-])\b(?:\d[ -]?){13,16}\b(?![\s-]?\d)")
PAN_RE = re.compile(r"\b[A-Z]{5}\d{4}[A-Z]\b")
AADHAAR_RE = re.compile(r"(?<![\d-])\b[2-9]\d{3}([\s-]?)\d{4}\1\d{4}\b(?![\s-]?\d)")
SSN_RE = re.compile(r"(?<![\d-])\b\d{3}-\d{2}-\d{4}\b(?![\s-]?\d)")

_OTP_SECRET_VALUE_RE = re.compile(
    r"(?i)(\b(?:otp|one[\s-]?time[\s-]?password|cvv|cvc|atm\s*pin|mpin|netbanking\s*password|pin(?!\s*code))\b"
    r"(?:\s*(?:is|was|code|:|=|number|no\.?))?\s*)(\d{3,8})\b"
)
_OTP_SECRET_BEFORE_RE = re.compile(
    r"(?i)\b(\d{3,8})(\s*(?:is\s+(?:the|your)\s+)?\b(?:otp|one[\s-]?time[\s-]?password|cvv|cvc|atm\s*pin|mpin|pin(?!\s*code))\b)"
)


def normalize_spoken_digits(text: str) -> str:
    """Convert sequences of >=4 spoken digits (e.g., 'four one one one') into digit strings."""

    def _replace(match: re.Match[str]) -> str:
        words = match.group(0).lower().split()
        return "".join(_WORD_TO_DIGIT[w] for w in words if w in _WORD_TO_DIGIT)

    return SPOKEN_DIGITS_RE.sub(_replace, text)


def luhn_check(digits: str) -> bool:
    if not digits.isdigit() or not (13 <= len(digits) <= 16):
        return False
    total = 0
    reverse_digits = digits[::-1]
    for idx, ch in enumerate(reverse_digits):
        n = int(ch)
        if idx % 2 == 1:
            n *= 2
            if n > 9:
                n -= 9
        total += n
    return total % 10 == 0


def mask_card_number(raw: str) -> str:
    digits = re.sub(r"\D", "", raw)
    if len(digits) >= 8:
        return f"{digits[:4]}-****-****-{digits[-4:]}"
    return "[REDACTED_CARD]"


def mask_pan(raw: str) -> str:
    if len(raw) == 10:
        return f"{raw[:2]}******{raw[-1]}"
    return "[REDACTED_PAN]"


def mask_aadhaar(raw: str) -> str:
    digits = re.sub(r"\D", "", raw)
    if len(digits) == 12:
        return f"XXXX-XXXX-{digits[-4:]}"
    return "[REDACTED_AADHAAR]"


def mask_ssn(raw: str) -> str:
    digits = re.sub(r"\D", "", raw)
    if len(digits) == 9:
        return f"XXX-XX-{digits[-4:]}"
    return "[REDACTED_SSN]"


def redact_sensitive_text(text: str) -> str:
    """
    Mask payment cards, PAN, Aadhaar, SSN, OTP, CVV, PIN, and spoken-digit card sequences
    while preserving surrounding violation context for auditors.
    """
    if not text:
        return text

    # 1. Mask spoken-digit sequences that represent card numbers / long sensitive digit strings
    def _mask_spoken(match: re.Match[str]) -> str:
        words = match.group(0).lower().split()
        digits = "".join(_WORD_TO_DIGIT[w] for w in words if w in _WORD_TO_DIGIT)
        if len(digits) >= 13 and luhn_check(digits):
            return mask_card_number(digits)
        if len(digits) == 12 and digits[0] in "23456789":
            return mask_aadhaar(digits)
        if len(digits) >= 6:
            return "[REDACTED_DIGITS]"
        return match.group(0)

    redacted = SPOKEN_DIGITS_RE.sub(_mask_spoken, text)

    # 2. Mask payment card numbers (13-16 digits)
    def _mask_card_match(match: re.Match[str]) -> str:
        digits = re.sub(r"\D", "", match.group(0))
        if luhn_check(digits) or len(digits) == 16:
            return mask_card_number(digits)
        return match.group(0)

    redacted = CARD_CANDIDATE_RE.sub(_mask_card_match, redacted)

    # 3. Mask PAN, Aadhaar, SSN
    redacted = PAN_RE.sub(lambda m: mask_pan(m.group(0)), redacted)
    redacted = AADHAAR_RE.sub(lambda m: mask_aadhaar(m.group(0)), redacted)
    redacted = SSN_RE.sub(lambda m: mask_ssn(m.group(0)), redacted)

    # 4. Mask OTP / CVV / PIN numeric secrets while preserving label context
    redacted = _OTP_SECRET_VALUE_RE.sub(r"\1[REDACTED_SECRET]", redacted)
    redacted = _OTP_SECRET_BEFORE_RE.sub(r"[REDACTED_SECRET]\2", redacted)

    return redacted


def redact_sensitive_structure(obj: Any) -> Any:
    """Recursively redact sensitive identifiers inside dicts/lists."""
    if isinstance(obj, str):
        return redact_sensitive_text(obj)
    if isinstance(obj, list):
        return [redact_sensitive_structure(item) for item in obj]
    if isinstance(obj, dict):
        return {k: redact_sensitive_structure(v) for k, v in obj.items()}
    return obj
