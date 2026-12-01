"""Expected request denials, with explicitly persisted denials where needed."""


class ServiceError(ValueError):
    def __init__(self, code, status=400, *, commit=False, details=None):
        super().__init__(code)
        self.code = code
        self.status = status
        self.commit = commit
        self.details = details
