// callsheet: shows new episode alerts and opens the episode when tapped. Caches nothing.
self.addEventListener("install", () => self.skipWaiting());
self.addEventListener("activate", e => e.waitUntil(self.clients.claim()));
self.addEventListener("push", e => {
  let m = {};
  try { m = e.data.json(); } catch {}
  e.waitUntil(self.registration.showNotification(m.title || "callsheet", { body: m.body || "", data: { open: m.open || "" } }));
});
self.addEventListener("notificationclick", e => {
  e.notification.close();
  const open = e.notification.data && e.notification.data.open;
  e.waitUntil(self.clients.matchAll({ type: "window", includeUncontrolled: true }).then(list => {
    const app = list.find(c => c.url.startsWith(self.registration.scope));
    if (app) return app.focus().then(() => app.postMessage({ open }));
    return self.clients.openWindow(self.registration.scope + (open ? "?ep=" + encodeURIComponent(open) : ""));
  }));
});
