"""Everything but the public paths: `manager --only console` (docs/reachability.md)."""
from .public_urls import urlpatterns as public
from .urls import urlpatterns as everything

urlpatterns = [p for p in everything if p not in public]
