// zendesk widget host app
app.post('/token', handler);
app.get("/oauth/token", handler);
const u = `${baseUrl}/token`;
const v = apiHost + '/token';
fetch(`https://${sub}.zendesk.com/api/v2/tickets.json`, { headers: { Authorization: `Bearer ${accessToken}` } });
const widgetKey = process.env.ZENDESK_WIDGET_KEY;
