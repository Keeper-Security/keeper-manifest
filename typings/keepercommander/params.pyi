from typing import Any

class KeeperParams:
    session_token: str
    user: Any
    password: Any
    server: Any
    config: dict[str, Any]
    device_token: Any
    device_private_key: Any
    record_cache: dict[str, Any]
    subfolder_record_cache: dict[str, list[str]]
    enterprise: dict[str, Any] | None
    def __init__(
        self,
        config_filename: str | None = None,
        config: Any = None,
        **kwargs: Any,
    ) -> None: ...
