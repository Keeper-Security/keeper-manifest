from typing import Any

class KeeperRecord:
    record_uid: str
    uid: str
    title: str
    record_type: str
    type: str
    custom: list[Any]
    custom_fields: list[Any]
    fields: list[Any]
    @staticmethod
    def load(params: Any, uid: str) -> Any: ...
