export const demo = {
  repo: 'payments-api (made-up sample data)',
  boundaries: ['internet > API > database'],
  components: [
    { id: 'C1', name: 'Invoice API', category: 'API', state: 'stateless', description: 'Returns invoices to signed-in customers.', technology: 'Python, FastAPI', data: 'Invoice records', exposure: 'internet', files: ['api/invoices.py'], connects: ['Order database'], interfaces: ['GET /invoices/{invoice_id}'], why: 'A route in api/invoices.py.' },
    { id: 'C2', name: 'Order API', category: 'API', state: 'stateless', description: 'Searches the orders of a customer.', technology: 'Python, FastAPI', data: 'Search text and orders', exposure: 'internet', files: ['api/orders.py'], connects: ['Order database'], interfaces: ['GET /orders/search'], why: 'A route in api/orders.py.' },
    { id: 'C3', name: 'Webhook handler', category: 'Service', state: 'stateless', description: 'Receives payment events and marks orders paid.', technology: 'Python, FastAPI', data: 'Payment events', exposure: 'internet', files: ['webhooks/verify.py'], connects: ['Order database', 'Payment provider'], interfaces: ['POST /webhooks/payment'], why: 'It checks a signature from the provider.' },
    { id: 'C4', name: 'Order database', category: 'Database', state: 'stateful', description: 'Keeps orders, invoices and refunds.', technology: 'SQL database', data: 'Orders, invoices, refunds', exposure: 'internal', files: ['db.py'], connects: [], interfaces: ['SQL'], why: 'db.py opens the connection.' },
    { id: 'C5', name: 'Signing secret', category: 'Secrets and keys', state: 'stateful', description: 'The key that payment events are signed with.', technology: 'Environment variable', data: 'Webhook signing key', exposure: 'internal', files: ['webhooks/verify.py'], connects: ['Webhook handler'], interfaces: [], why: 'verify.py reads it to check each event.' },
  ],
  entries: [
    { id: 'EN1', name: 'Invoice lookup', file: 'api/invoices.py', line: 40, code: '@router.get("/invoices/{invoice_id}")', data: 'invoice_id from the URL' },
    { id: 'EN2', name: 'Order search', file: 'api/orders.py', line: 19, code: 'def search(q: str,', data: 'search text from the query string' },
    { id: 'EN3', name: 'Payment webhook', file: 'webhooks/verify.py', line: 7, code: 'def verify(body: bytes, header: str):', data: 'body and signature header' },
  ],
  exits: [
    { id: 'EX1', name: 'Invoice returned', file: 'api/invoices.py', line: 47, code: 'return inv', data: 'the whole invoice' },
    { id: 'EX2', name: 'Order query', file: 'api/orders.py', line: 22, code: 'return db.execute(text(sql)).all()', data: 'SQL sent to the database' },
  ],
  reviewed: { T1: 'One weakness found.', T2: 'One weakness found.', T4: 'One weakness found.' },
  actors: [
    { id: 'A1', name: 'Outside user', goal: "Read other people's data", access: 'A normal account', skill: 'Low' },
    { id: 'A2', name: 'Insider', goal: 'Move money without a trace', access: 'Support console', skill: 'Medium' },
    { id: 'A3', name: 'Forger', goal: 'Get goods without paying', access: 'The public webhook URL', skill: 'High' },
  ],
  assets: [
    { id: 'D1', name: 'Invoice data', sensitivity: 'PII', location: 'invoices table' },
    { id: 'D2', name: 'Order database', sensitivity: 'PII', location: 'PostgreSQL' },
    { id: 'D3', name: 'Money', sensitivity: 'Financial', location: 'Payment provider' },
  ],
  dfd: {
    externals: ['Customer', 'Support agent', 'Payment provider'],
    stores: ['Order database'],
    processes: [['Invoice API', 'api/invoices.py'], ['Order API', 'api/orders.py'], ['Refund API', 'api/refunds.py'], ['Webhook handler', 'webhooks/verify.py']].map(([name, file], i) => ({ id: `P${i + 1}`, name, files: [file] })),
    flows: [['Customer', 'Invoice API', 'invoice_id from the URL', true], ['Invoice API', 'Customer', 'the invoice', true], ['Customer', 'Order API', 'search text', true],
      ['Order API', 'Order database', 'SQL query', false], ['Support agent', 'Refund API', 'refund request', true], ['Refund API', 'Order database', 'refund record', false],
      ['Payment provider', 'Webhook handler', 'payment event', true], ['Webhook handler', 'Order database', 'order marked paid', false]].map(([from, to, data, crosses], i) => ({ id: `F${i + 1}`, from, to, data, crosses })),
  },
  threats: [
    { id: 'T1', actors: ['A1'], assets: ['D1'], likelihood: 3, impact: 4, preconditions: ['has any account', 'IDs are sequential'], stride: 'Elevation of privilege', severity: 'critical', title: "Read another user's invoice", description: 'A signed-in user asks for an invoice that is not theirs.', files: ['api/invoices.py'] },
    { id: 'T2', actors: ['A1'], assets: ['D1', 'D2'], likelihood: 3, impact: 3, preconditions: ['has any account'], stride: 'Tampering', severity: 'high', title: 'SQL injection in order search', description: 'Search text changes the query.', files: ['api/orders.py'] },
    { id: 'T3', actors: ['A2'], assets: ['D3'], likelihood: 2, impact: 2, preconditions: ['can issue refunds'], stride: 'Repudiation', severity: 'medium', title: 'Deny issuing a refund', description: 'Refunds may not be audit-logged.', files: ['api/refunds.py'] },
    { id: 'T4', actors: ['A3'], assets: ['D3'], likelihood: 1, impact: 3, preconditions: ['can reach the webhook URL'], stride: 'Spoofing', severity: 'medium', title: 'Forge a payment webhook', description: 'A fake webhook marks an order paid.', files: ['webhooks/verify.py'] },
  ],
  findings: [
    { threatId: 'T1', title: 'No ownership check on invoice lookup', severity: 'critical', file: 'api/invoices.py', startLine: 44, endLine: 44,
      why: 'Any signed-in user can read any invoice by changing the ID.', flow: ['invoice_id from the URL', 'no owner check', 'return inv'],
      evidence: 'Line 44 loads by ID only.', fix: 'Return 404 unless inv.owner_id == user.id.', decision: null,
      remediation: { title: 'Add owner check to invoice lookup', before: 'if inv is None:', after: 'if inv is None or inv.owner_id != user.id:', effort: 'small', test: "user A requests B's invoice and gets 404" },
      code: { start: 40, lines: ['@router.get("/invoices/{invoice_id}")', 'def get_invoice(invoice_id: int,', '                user=Depends(current_user)):', '    # authenticated only', '    inv = db.get(Invoice, invoice_id)', '    if inv is None:', '        raise HTTPException(404)', '    return inv'] } },
    { threatId: 'T2', title: 'Search text is formatted into SQL', severity: 'high', file: 'api/orders.py', startLine: 21, endLine: 21,
      why: 'User text becomes part of the SQL statement.', flow: ['q from the query string', 'f-string', 'db.execute'],
      evidence: 'Line 21 builds SQL with an f-string.', fix: 'Use bound parameters.', decision: null,
      remediation: { title: 'Bind SQL parameters', before: 'sql = f"... LIKE \'%{q}%\'"', after: 'sql = "... LIKE :q"', effort: 'small', test: "q = ' OR 1=1 -- returns nothing" },
      code: { start: 19, lines: ['def search(q: str,', '           user=Depends(current_user)):', '    sql = f"SELECT * FROM orders WHERE note LIKE \'%{q}%\'"', '    return db.execute(text(sql)).all()'] } },
    { threatId: 'T4', title: 'Signature compared in variable time', severity: 'medium', file: 'webhooks/verify.py', startLine: 9, endLine: 9,
      why: 'String equality can leak how many characters matched.', flow: ['X-Signature header', '== comparison', 'mark order paid'],
      evidence: 'Line 9 compares with ==.', fix: 'Use hmac.compare_digest(mac, header).', decision: null,
      remediation: { title: 'Compare signatures in constant time', before: 'return mac == header', after: 'return hmac.compare_digest(mac, header)', effort: 'small', test: 'a wrong signature is rejected' },
      code: { start: 7, lines: ['def verify(body: bytes, header: str):', '    mac = hmac.new(SECRET, body, sha256).hexdigest()', '    return mac == header'] } },
  ],
};

// The sample files behind the sample findings, with the flagged lines at the right numbers.
export function demoFiles() {
  const files = Object.fromEntries(demo.findings.map((f) => [f.file, [...Array(f.code.start - 1).fill(''), ...f.code.lines]]));
  files['api/refunds.py'] = ['def refund(order_id: int, user=Depends(support)):', '    payments.refund(order_id)'];
  return files;
}
