"""Blueprint registration."""
from . import (
    auth, pages, alerts, systems, incidents,
    playbooks_routes, automation, reports, audit,
    analysis, metrics, settings,deadline,
)


def register_blueprints(app):
    for mod in (
        auth, pages, alerts, systems, incidents,
        playbooks_routes, automation, reports, audit,
        analysis, metrics, settings,deadline,
    ):
        app.register_blueprint(mod.bp)