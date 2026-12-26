const $ = (id) => document.getElementById(id);
const STATE = { open: 'Waiting', approved: 'Approved', declined: 'Declined' };

function el(tag, text, className) {
  const e = document.createElement(tag);
  if (text) e.textContent = text;
  if (className) e.className = className;
  return e;
}

async function call(path, body) {
  const res = await fetch(path, body && { method: 'POST', headers: { 'Content-Type': 'application/json' }, body: JSON.stringify(body) });
  const data = await res.json();
  if (!res.ok) throw new Error(data.error?.message || 'Something went wrong');
  return data;
}

async function run(work) {
  $('error').textContent = '';
  try { await work(); await load(); } catch (e) { $('error').textContent = e.message; }
}

function row(r, me) {
  const li = el('li');
  const what = el('div', r.item);
  what.append(el('small', [r.by, r.reason].filter(Boolean).join(': ')));
  li.append(what);
  if (r.status === 'open' && me.canDecide) {
    for (const [status, label] of [['approved', 'Approve'], ['declined', 'Decline']]) {
      const b = el('button', label, status === 'declined' ? 'quiet' : '');
      b.setAttribute('aria-label', `${label} ${r.item}`);
      b.onclick = () => run(() => call(`./api/requests/${r.id}/${status}`, {}));
      li.append(b);
    }
  } else {
    li.append(el('span', STATE[r.status] + (r.decidedBy ? ` by ${r.decidedBy}` : ''), `state ${r.status}`));
  }
  return li;
}

async function load() {
  const { me, requests } = await call('./api/requests');
  $('who').textContent = `Signed in through AppCrane as ${me.name}. ${me.canDecide ? 'You run this app, so you can approve requests.' : 'The people who run this app approve requests.'}`;
  $('list').replaceChildren(...requests.map((r) => row(r, me)));
}

$('ask').onsubmit = (e) => {
  e.preventDefault();
  const form = e.target;
  run(async () => { await call('./api/requests', { item: form.item.value, reason: form.reason.value }); form.reset(); });
};
run(async () => {});
