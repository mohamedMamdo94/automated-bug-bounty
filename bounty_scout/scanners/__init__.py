from __future__ import annotations

from .cors import CorsScanner
from .headers import HeadersScanner
from .methods import MethodsScanner
from .securitytxt import SecurityTxtScanner
from .tls import TlsScanner

ALL_SCANNERS = {
    "headers": HeadersScanner,
    "cors": CorsScanner,
    "methods": MethodsScanner,
    "tls": TlsScanner,
    "securitytxt": SecurityTxtScanner,
}
