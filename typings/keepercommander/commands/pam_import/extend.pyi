from typing import Any

from keepercommander.commands.pam_import.edit import PAMProjectImportCommand

class PAMProjectExtendCommand(PAMProjectImportCommand):
    def execute(self, params: Any, **kwargs: Any) -> Any: ...
