# deceptionfield-web (Python)

Decoy routes, a honey cookie and a honey form field for a Python web application, reporting to Deceptionfield. See [Web app deception](../../docs/web-deception.md).

```python
from deceptionfield_web import WSGIMiddleware, ASGIMiddleware
app = WSGIMiddleware(app)   # Flask: app.wsgi_app = WSGIMiddleware(app.wsgi_app)
app = ASGIMiddleware(app)   # Starlette, FastAPI, Quart
```

Django: add `"deceptionfield_web.DjangoMiddleware"` first in `MIDDLEWARE`.

The settings are the `DF_WEB_TRAP_*` lines the trap shows in Deceptionfield. Without `DF_WEB_TRAP_URL` and `DF_WEB_TRAP_KEY` the middleware does nothing. Standard library only; Python 3.9 or later.
