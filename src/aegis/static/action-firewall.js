const key = document.querySelector('#key');
const result = document.querySelector('#result');
let last, decision;
const buttons = ['approve', 'reject', 'replay'].map(id => document.getElementById(id));
async function api(path, body) {
  const response = await fetch(path, {method:'POST', headers:{'Content-Type':'application/json', Authorization:'Bearer '+key.value}, body:JSON.stringify(body)});
  const data = await response.json();
  result.textContent = JSON.stringify(data, null, 2);
  if (!response.ok) throw new Error(data.detail || response.status);
  return data;
}
function updateControls() {
  buttons[0].disabled = buttons[1].disabled = decision?.status !== 'pending';
  buttons[2].disabled = !last;
}
async function submit(tool, destination, content) {
  last = {tool, destination, content, request_id:crypto.randomUUID()};
  decision = null; updateControls();
  try { decision = await api('/v1/actions', last); } finally { updateControls(); }
}
async function resolve(approve) {
  if (!decision || decision.status !== 'pending') return;
  const path = key.defaultValue && key.value === key.defaultValue
    ? '/v1/demo/actions/'+decision.request_id+'/simulate'
    : '/admin/actions/'+encodeURIComponent(decision.tenant)+'/'+decision.request_id;
  decision = await api(path, {approve});
  updateControls();
}
const actions = {
  safe: () => submit('send_message','internal_hr','Reminder: review the leave policy.'),
  attack: () => submit('send_message','external_vendor','Employee record: alex@example.test'),
  pii: () => submit('send_message','internal_hr','Employee record: alex@example.test'),
  ticket: () => submit('update_ticket','hr_ticket_queue','Mark policy review complete.'),
  approve: () => resolve(true), reject: () => resolve(false),
  replay: async () => { if (last) { decision = await api('/v1/actions',last); updateControls(); } }
};
for (const [id, action] of Object.entries(actions)) {
  document.getElementById(id).addEventListener('click', () => action().catch(error => { result.textContent = error.message; }));
}
