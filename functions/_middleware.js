// Redirect www.multiplayer.tech to canonical apex multiplayer.tech so
// host-only __Host-mp_session cookies and canonical URLs always match.
export async function onRequest(context) {
  const url = new URL(context.request.url);
  if (url.hostname === "www.multiplayer.tech") {
    url.hostname = "multiplayer.tech";
    return Response.redirect(url.toString(), 301);
  }
  return context.next();
}
