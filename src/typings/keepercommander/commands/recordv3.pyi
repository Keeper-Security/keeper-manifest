from typing import Any

class RecordAddCommand:
    def execute(self, params: Any, **kwargs: Any) -> Any: ...

class RecordEditCommand:
    def execute(self, params: Any, **kwargs: Any) -> Any: ...
