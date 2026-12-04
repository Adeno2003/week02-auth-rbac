const form = document.querySelector('#credentials');
const result = document.querySelector('#result');

async function request(route, options) {
  try {
    const response = await fetch('/api/' + route, options);
    const data = await response.json();
    result.textContent = response.status + ' · ' + (data.message ?? data.username + ' (' + data.role + ')');
    return response.ok;
  } catch {
    result.textContent = 'Could not reach the server.';
    return false;
  }
}

form.addEventListener('submit', async event => {
  event.preventDefault();
  const route = event.submitter?.value ?? 'login';
  const fields = Object.fromEntries(new FormData(form));
  if (await request(route, {
    method: 'POST',
    headers: { 'Content-Type': 'application/json' },
    body: JSON.stringify(fields)
  })) form.elements.password.value = '';
});

document.querySelectorAll('[data-route]').forEach(button => {
  button.addEventListener('click', () => {
    const route = button.dataset.route;
    request(route, { method: route === 'logout' ? 'POST' : 'GET' });
  });
});
