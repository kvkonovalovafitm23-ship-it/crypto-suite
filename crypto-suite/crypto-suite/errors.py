class CryptoSuiteError(Exception):
    """Base exception for this project."""

class IntegrityError(CryptoSuiteError):
    pass

class BadPasswordError(CryptoSuiteError):
    pass

class InvalidFormatError(CryptoSuiteError):
    pass

class KeyPolicyError(CryptoSuiteError):
    pass
