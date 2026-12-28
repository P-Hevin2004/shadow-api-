"""
ShadowHunter — Evidence Connector Registry
===========================================
Thread-safe registry for dynamically registering, retrieving, and discovering
evidence discovery connectors.
"""

import threading
from typing import Dict, Type, List, Optional, Any

from .base import BaseEvidenceConnector
from .exceptions import UnsupportedFormatError


class ConnectorRegistry:
    """
    Central thread-safe registry for all evidence discovery connectors.
    """
    _lock = threading.Lock()
    _connectors: Dict[str, Type[BaseEvidenceConnector]] = {}

    @classmethod
    def register(cls, connector_cls: Type[BaseEvidenceConnector]):
        """Register a connector class by its unique connector_id."""
        if not issubclass(connector_cls, BaseEvidenceConnector):
            raise TypeError(f"Connector class {connector_cls} must inherit from BaseEvidenceConnector")

        cid = connector_cls.connector_id
        if not cid or cid == 'base_connector':
            raise ValueError(f"Connector {connector_cls} must define a valid, unique 'connector_id'")

        with cls._lock:
            cls._connectors[cid] = connector_cls

    @classmethod
    def unregister(cls, connector_id: str):
        """Unregister a connector class."""
        with cls._lock:
            cls._connectors.pop(connector_id, None)

    @classmethod
    def get(cls, connector_id: str, **kwargs) -> BaseEvidenceConnector:
        """Instantiate and return a registered connector by identifier."""
        with cls._lock:
            connector_cls = cls._connectors.get(connector_id)

        if not connector_cls:
            raise UnsupportedFormatError(
                f"No connector registered with ID '{connector_id}'. Available: {list(cls._connectors.keys())}"
            )
        return connector_cls(**kwargs)

    @classmethod
    def list_available(cls) -> List[Dict[str, Any]]:
        """List metadata for all currently registered connectors."""
        with cls._lock:
            result = []
            for cid, ccls in cls._connectors.items():
                result.append({
                    'connector_id': cid,
                    'name': ccls.connector_name,
                    'source_type': ccls.source_type,
                    'supported_formats': ccls.supported_formats,
                    'default_reliability': ccls.default_reliability,
                    'max_file_size_bytes': ccls.max_file_size_bytes,
                })
            return result

    @classmethod
    def clear(cls):
        """Clear all registered connectors (useful for test resets)."""
        with cls._lock:
            cls._connectors.clear()


def register_connector(connector_id: Optional[str] = None):
    """
    Decorator for registering connector classes.
    Usage:
        @register_connector('access_log')
        class AccessLogConnector(BaseEvidenceConnector):
            ...
    """
    def decorator(cls_target: Type[BaseEvidenceConnector]):
        if connector_id:
            cls_target.connector_id = connector_id
        ConnectorRegistry.register(cls_target)
        return cls_target
    return decorator

