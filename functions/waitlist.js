// POST /waitlist: record an invite request. The form posts without page script;
// the answer is a 303 redirect to /#noted or /#check, which the page shows with
// CSS :target. Storage is the D1 database bound as DB (schema in db/waitlist.sql).
// A repeated address keeps its first row and gets the same answer as a new one,
// so the form does not reveal who is already on the list.
//
// Strictly rejects non-production hostnames (e.g. *.pages.dev) before touching D1
// or NOTIFY_RPC so edge WAF rules on multiplayer.tech cannot be bypassed.

const ADDRESS = /^[^\s@<>"]+@[^\s@<>"]+\.[^\s@<>"]+$/;
const NOTE_LIMIT = 1000;
const enc = new TextEncoder();

const back = (request, note) =>
  Response.redirect(new URL(`/#${note}`, request.url).toString(), 303);

async function hashIpPrefixHex(rawIp) {
  const ip = String(rawIp ?? 'unknown').trim().toLowerCase();
  let norm = ip;
  if (ip.startsWith('::ffff:')) {
    norm = ip.slice(7);
  } else if (ip.includes(':')) {
    const halves = ip.split('::');
    const left = halves[0] ? halves[0].split(':') : [];
    const right = halves[1] ? halves[1].split(':') : [];
    const fill = Math.max(0, 8 - left.length - right.length);
    const groups = halves.length === 2 ? [...left, ...Array(fill).fill('0'), ...right] : ip.split(':');
    norm = groups.slice(0, 3).map((g) => g.padStart(4, '0')).join(':') + '::/48';
  }
  const digest = new Uint8Array(await crypto.subtle.digest('SHA-256', enc.encode(`mp-wl-ip-v1:${norm}`)));
  return Array.from(digest.subarray(0, 16), (b) => b.toString(16).padStart(2, '0')).join('');
}

export async function onRequestPost({ request, env, waitUntil }) {
  // Enforce canonical production hostname so *.pages.dev / www cannot bypass WAF.
  let reqHost = '';
  try {
    reqHost = new URL(request.url).hostname.toLowerCase();
  } catch {
    return new Response('Bad request.', { status: 400 });
  }
  if (reqHost !== 'multiplayer.tech') {
    return new Response('Forbidden host.', { status: 403 });
  }

  let form;
  try { form = await request.formData(); } catch { return new Response('Expected a form.', { status: 400 }); }

  // Bots fill the field people never see; they get the same answer as a person.
  if (form.get('website')) return back(request, 'noted');

  const email = String(form.get('email') ?? '').trim().toLowerCase();
  if (email.length > 254 || !ADDRESS.test(email)) return back(request, 'check');
  const note = String(form.get('note') ?? '').trim().slice(0, NOTE_LIMIT);
  const createdAt = new Date().toISOString();

  const result = await env.DB.prepare(
    'INSERT INTO waitlist (email, note, created_at) VALUES (?1, ?2, ?3) ON CONFLICT (email) DO NOTHING')
    .bind(email, note, createdAt)
    .run();

  // Notify operator ONLY on a genuinely new row (changes === 1), out-of-band via waitUntil.
  if (result?.meta?.changes === 1 && env.NOTIFY_RPC) {
    const rawIp = request.headers.get('cf-connecting-ip') ?? 'unknown';
    const id = typeof result.meta.last_row_id === 'number' ? result.meta.last_row_id : null;
    waitUntil(
      (async () => {
        const ipPrefixHashHex = await hashIpPrefixHex(rawIp);
        await env.NOTIFY_RPC.notifyWaitlistSignup({
          id,
          email,
          note,
          createdAt,
          ipPrefixHashHex,
        });
      })().catch(() => {}),
    );
  }
  return back(request, 'noted');
}
