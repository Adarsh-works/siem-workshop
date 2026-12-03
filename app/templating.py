"""Jinja2 template rendering, pagination helper, and Flask-compatible template globals."""

from __future__ import annotations

from dataclasses import dataclass
from pathlib import Path
from typing import Any
from urllib.parse import urlencode

import jinja2
from fastapi import Request
from fastapi.templating import Jinja2Templates

from app.security import get_csrf_token, pop_flashed_messages


@dataclass
class Pagination:
    """Lightweight pagination object matching template expectations."""

    items: list[Any]
    total: int
    page: int
    per_page: int

    @property
    def pages(self) -> int:
        return max(1, (self.total + self.per_page - 1) // self.per_page)

    @property
    def has_prev(self) -> bool:
        return self.page > 1

    @property
    def has_next(self) -> bool:
        return self.page < self.pages

    @property
    def prev_num(self) -> int:
        return max(1, self.page - 1)

    @property
    def next_num(self) -> int:
        return min(self.pages, self.page + 1)


def paginate_query(query, page: int = 1, per_page: int = 15) -> Pagination:
    """Execute count + offset/limit slice on a SQLAlchemy query."""
    total = query.count()
    pages = max(1, (total + per_page - 1) // per_page)
    safe_page = max(1, min(page, pages))
    items = query.offset((safe_page - 1) * per_page).limit(per_page).all()
    return Pagination(items=items, total=total, page=safe_page, per_page=per_page)


@jinja2.pass_context
def _template_url_for(context: dict[str, Any], endpoint: str, **params: Any) -> str:
    request: Request = context["request"]

    if endpoint == "static":
        filename = params.pop("filename", "")
        return str(request.url_for("static", path=filename))

    # Match Starlette route by name to separate path parameters from query parameters
    path_param_names: set[str] = set()
    for route in request.app.routes:
        if getattr(route, "name", None) == endpoint:
            path_param_names = set(getattr(route, "param_convertors", {}).keys())
            break

    path_kwargs: dict[str, Any] = {}
    query_kwargs: dict[str, Any] = {}
    for k, v in params.items():
        if k in path_param_names:
            path_kwargs[k] = v
        elif v is not None and v != "":
            query_kwargs[k] = v

    base_url = str(request.url_for(endpoint, **path_kwargs))
    if query_kwargs:
        return f"{base_url}?{urlencode(query_kwargs)}"
    return base_url


@jinja2.pass_context
def _template_csrf_token(context: dict[str, Any]) -> str:
    return get_csrf_token(context["request"])


@jinja2.pass_context
def _template_flashes(context: dict[str, Any], with_categories: bool = False) -> list:
    return pop_flashed_messages(context["request"], with_categories=with_categories)


def build_templates(settings) -> Jinja2Templates:
    """Configure Jinja2Templates with SOC globals and helper functions."""
    templates_dir = Path(__file__).resolve().parent / "templates"
    templates = Jinja2Templates(directory=str(templates_dir))
    templates.env.globals.update(
        {
            "url_for": _template_url_for,
            "csrf_token": _template_csrf_token,
            "get_flashed_messages": _template_flashes,
            "app_name": settings.APP_NAME,
            "app_environment": settings.ENVIRONMENT,
            "app_host": settings.APP_HOST,
        }
    )
    return templates


def render_page(
    request: Request,
    template_name: str,
    context: dict[str, Any] | None = None,
    status_code: int = 200,
):
    """Render an HTML template with current_user and active route metadata."""
    templates: Jinja2Templates = request.app.state.templates
    route = request.scope.get("route")
    route_name = getattr(route, "name", "") or ""
    blueprint_name = route_name.split(".", 1)[0] if "." in route_name else ""

    ctx: dict[str, Any] = {
        "current_user": getattr(request.state, "current_user", None),
        "route_name": route_name,
        "blueprint_name": blueprint_name,
    }
    if context:
        ctx.update(context)
    return templates.TemplateResponse(request, template_name, ctx, status_code=status_code)
