"""KeeperSDK provider spike — see docs/design/KEEPERSDK_PROVIDER_SPIKE.md."""

from __future__ import annotations


class KeeperSdkProvider:
    def __init__(self, *args: object, **kwargs: object) -> None:
        raise NotImplementedError(
            "KeeperSdkProvider spike; see docs/design/KEEPERSDK_PROVIDER_SPIKE.md"
        )
