# @deceptionfield/web (Node)

Decoy routes, a honey cookie and a honey form field for an Express or Connect application, reporting to Deceptionfield. See [Web app deception](../../../docs/web-deception.md).

```js
const { trap } = require("@deceptionfield/web");
app.use(express.urlencoded({ extended: false }));
app.use(trap()); // settings from the DF_WEB_TRAP_* variables
```

Without `DF_WEB_TRAP_URL` and `DF_WEB_TRAP_KEY` the middleware passes every request on. No dependencies; Node 18 or later.
