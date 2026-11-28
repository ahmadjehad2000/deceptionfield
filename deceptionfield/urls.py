from django.contrib.auth.views import LogoutView
from .login_limits import BoundedLoginView
from django.urls import path
from django.conf import settings
from . import organization, dashboard_geo, configure
from . import views, monitoring, editor, runtime, destinations
from . import commissioning, workspace_cases, workspace_placements, workspace_operations
from . import management_api
from .wire import wire
from .jira import request_sync

urlpatterns = [
    path("findings/<int:pk>/jira/", request_sync, name="jira-sync"),
    path("api/v1/sensors/<slug:name>/observations/<uuid:event_id>/", management_api.observation, name="api-observation"),
    path("api/v1/sensors/<slug:name>/commissions/<int:pk>/readiness/", management_api.commissioning_readiness),
    path("api/v1/sensors/", management_api.sensors, name="api-sensors"),
    path("api/v1/sensors/<slug:name>/deployment/", management_api.deployment, name="api-deployment"),
    path("api/v1/sensors/<slug:name>/listening/", management_api.listening, name="api-listening"),
    path('geolocation/',dashboard_geo.geolocation,name='geolocation'),path('configure/',configure.configure,name='configure'),
    path('findings/<int:pk>/case/',workspace_cases.cases,name='soc-case'),
    path("login/",BoundedLoginView.as_view(template_name="login.html",extra_context={"org_enabled":bool(settings.CONFIG.get("organization"))})),path("logout/",LogoutView.as_view()),
    path("organization/login/",organization.start),path("organization/callback/",organization.callback),
    path("",monitoring.landing),path("findings/",views.findings),
    path("cases/",workspace_cases.cases,name="cases"),
    path("placements/history/",views.placements),path("placements/<slug:name>/<slug:key>/",workspace_placements.placements,name="placement-detail"),
    path("operations/",workspace_operations.operations,name="operations"),
    path("operations/<slug:kind>/<slug:record>/",workspace_operations.operations,name="operation-detail"),path("findings/<int:pk>/review/",views.review,name="review"),
    path("findings/<int:pk>/packet/", views.packet, name="packet"),
    path("findings/<int:pk>/intelligence/", views.intelligence_review, name="intelligence"),
    path("deployments/<slug:name>/configure/",editor.editor,name="editor"),path("deployments/<slug:name>/commission/", commissioning.start, name="commission"),
    path("deployments/<slug:name>/commission/<int:pk>/", commissioning.trace, name="commission-trace"),
    path("observations/",views.observations),path("observations/<int:pk>/",views.observations,name="observation"),
    path("destinations/",destinations.destinations,name="destinations"),path("placements/",workspace_placements.placements,name="placements"),path("deployments/",views.deployments),
    path("sensors/<slug:name>/runtime/",runtime.runtime,name="runtime"),path("sensors/enroll/",views.enrollment),
    path("deployments/<slug:name>/",views.deployments,name="deployment"),path("fleet/",monitoring.fleet),path("sensors/<slug:name>/status/",monitoring.fleet,name="sensor-detail"),path("overview/",monitoring.overview,name="overview"),path("home/",monitoring.landing,name="home"),
    path("fleet/<slug:name>/<slug:destination>/",views.delivery,name="delivery"),path("wire/<slug:operation>/",wire)]
