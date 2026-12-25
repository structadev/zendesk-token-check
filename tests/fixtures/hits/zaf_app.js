// Zendesk app (ZAF) calling its own instance with a secure setting
client.request({
  url: '/api/v2/tickets.json',
  headers: { Authorization: 'Basic ' + btoa('{{setting.email}}/token:{{setting.token}}') },
  secure: true,
});
