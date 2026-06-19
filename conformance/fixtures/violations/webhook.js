// VIOLATION fixture: an inbound webhook server breaks Inv 2 (Airlock is a scheduled
// job, not a service). Triggers no-public-inbound (WARN).
const express = require("express");
const app = express();
app.post("/webhook/gmail", (req, res) => res.sendStatus(200));
app.listen(8080);
