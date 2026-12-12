'use strict';
const { test } = require('node:test');
const assert = require('node:assert/strict');
const { Readable } = require('node:stream');
const crypto = require('node:crypto');
const fs = require('node:fs');
const path = require('node:path');
const S = require('../security');
const { createApp, ARGON } = require('../app');
const { configuration, verifySchema } = require('../server');
const Stripe = require('stripe');
const argon2 = require('argon2');
const config = { origin: 'https://shop.example', webhookSecret: 'whsec_test', publishableKey: 'pk_test_example' };
function fixture() {
  const users = new Map(), orders = new Map(), intents = new Map(), logs = [], hashes = [], keys = new Map();
  const db = { async execute(sql, args = []) {
    if (sql.startsWith('INSERT INTO users')) {
      if (users.has(args[1])) throw Object.assign(new Error(), { code: 'ER_DUP_ENTRY' });
      users.set(args[1], { id: 1, name: args[0], email: args[1], password_hash: args[2] }); return [{insertId: 1}];
    }
    if (sql.startsWith('SELECT id, name')) return [[users.get(args[0])].filter(Boolean)];
    if (sql.startsWith('INSERT INTO orders')) {
      if (orders.has(args[3])) throw Object.assign(new Error(), { code: 'ER_DUP_ENTRY' });
      orders.set(args[3], { id: orders.size + 1, user: args[0] }); return [{insertId: orders.size}];
    }
    if (sql.startsWith('SELECT id FROM orders')) { const row = orders.get(args[0]); return [row && row.user === args[1] ? [row] : []]; }
    throw new Error('Unexpected SQL');
  } };
  const stripe = { webhooks: new Stripe('sk_test_fake').webhooks, paymentIntents: {
    async create(params, {idempotencyKey}) {
      if (keys.has(idempotencyKey)) {
        const previous = keys.get(idempotencyKey);
        if (JSON.stringify(previous.params) !== JSON.stringify(params)) throw Object.assign(new Error(), { type: 'StripeIdempotencyError' });
        return previous.payment;
      }
      const payment = {...params, id: `pi_${intents.size+1}`, client_secret: 'test_secret', status: 'requires_payment_method', amount_received: 0};
      intents.set(payment.id, payment); keys.set(idempotencyKey, {params, payment}); return payment;
    }, async retrieve(id) { return intents.get(id); }
  } };
  const app = createApp({ db, stripe, config, dummyHash: 'dummy', argon2: {
    async hash(value) { return `hash:${value}`; }, async verify(digest, value) { hashes.push(digest); return digest === `hash:${value}`; }
  }, taxMap: new Map([['10001', {state:'NY', combinedRate:0.08875}]]), log: entry => logs.push(entry),
  get: async url => url.includes('pwnedpasswords') ? `${'A'.repeat(35)}:0` : JSON.stringify({ result: { addressMatches: [{ matchedAddress: '123 MAIN ST, NEW YORK, NY, 10001', addressComponents: { city: 'NEW YORK', state:'NY', zip:'10001' } }] } }) });
  async function request(route, {method = 'POST', body = {}, headers = {}, ip = '127.0.0.1', raw} = {}) {
    const payload = raw ?? JSON.stringify(body);
    const req = Readable.from([Buffer.from(payload)]); req.method = method; req.url = route; req.socket = {remoteAddress:ip};
    req.headers = {origin:config.origin, 'content-type':'application/json', ...headers}; req.rawHeaders = Object.entries(req.headers).flat();
    const responseHeaders = {};
    const res = { setHeader(k,v) { responseHeaders[k.toLowerCase()] = v; }, getHeader(k) {return responseHeaders[k.toLowerCase()];},
      writeHead(status,h={}) { this.status=status; for(const [k,v] of Object.entries(h)) this.setHeader(k,v); },
      end(value) {this.body=value?.toString()||''; this.writableEnded=true;} };
    await app.handler(req,res);
    return {status:res.status||200, headers:responseHeaders, body:res.body, json: () => JSON.parse(res.body)};
  }
  return {request, ...app, users, orders, intents, logs, hashes, stripe, keys};
}
const customer = {name:'Test User', email:'test@example.com', street:'123 Main St', city:'New York', state:'NY'};
const token = 'b'.repeat(64);
const checkout = () => ({items:[{name:'Organic Ashwagandha', price:0}], zipCode:'10001', customer, checkoutAttempt:crypto.randomUUID()});
const guest = {cookie:`checkout_id=${token}`};
test('sessions hash tokens, rotate, cap per account and expire on idle/absolute time', () => {
  let now=0; const sessions=new S.Sessions({now:()=>now,capacity:10});
  const first=sessions.create(1); assert.equal(sessions.entries.has(first),false); assert.ok(sessions.entries.has(S.hash(first)));
  const second=sessions.create(1,first); assert.equal(sessions.get(first),null); assert.equal(sessions.get(second).userId,1);
  now=1800000; assert.equal(sessions.get(second),null);
  const third=sessions.create(1); for(let i=0;i<7;i++){now+=1000000;sessions.get(third);} now+=200001; assert.equal(sessions.get(third),null);
  for(let i=0;i<20;i++) sessions.create(2); assert.equal(sessions.entries.size,5);
});
test('rate limits fail closed at capacity and recover after expiry',()=>{let now=0;const l=new S.Limiter(1,()=>now);assert.ok(l.take('a',1,10));assert.ok(!l.take('a',1,10));assert.ok(!l.take('b',1,10));now=11;assert.ok(l.take('b',1,10));});
test('concurrent work is bounded and slots release after errors',async()=>{const gate=S.gate(1);let release;const work=gate(()=>new Promise(r=>release=r));await assert.rejects(gate(async()=>{}),{status:503});release();await work;await assert.rejects(gate(async()=>{throw Error('x');}));await gate(async()=>{});});
test('real Argon2id hashing and verification',async()=>{const digest=await argon2.hash('Example!Password123',ARGON);assert.match(digest,/^\$argon2id\$/);assert.ok(await argon2.verify(digest,'Example!Password123'));assert.equal(await argon2.verify(digest,'wrong'),false);});
test('breach lookup uses only a padded hash prefix and fails closed',async()=>{
 const password='Example!Password123', digest=crypto.createHash('sha1').update(password).digest('hex').toUpperCase();
 await assert.rejects(S.breached(password,async(url,headers)=>{assert.equal(url,`https://api.pwnedpasswords.com/range/${digest.slice(0,5)}`);assert.equal(headers['Add-Padding'],'true');return `${digest.slice(5)}:1`;}),{status:400});
 await S.breached(password,async()=>`${digest.slice(5)}:0`);
 await assert.rejects(S.breached(password,async()=>{throw Error();}),{status:503});
 await assert.rejects(S.breached(password,async()=>'<html>failure</html>'),{status:503});
});
test('CSRF rejects absent and hostile origins even with spoofed Host',async()=>{const f=fixture();for(const origin of ['', 'https://evil.example','null']){const r=await f.request('/api/logout',{headers:{origin,host:'evil.example'}});assert.equal(r.status,403);} assert.equal((await f.request('/api/logout')).status,200);assert.ok(f.logs.some(l=>l.event==='csrf_rejected'));});
test('methods, content type, encoding, malformed JSON and oversized bodies rejected',async()=>{const f=fixture();assert.equal((await f.request('/api/login',{method:'GET'})).status,405);assert.equal((await f.request('/',{method:'POST'})).status,405);assert.equal((await f.request('/api/login',{headers:{'content-type':'text/plain'}})).status,415);assert.equal((await f.request('/api/login',{headers:{'content-encoding':'gzip'}})).status,415);for(const raw of ['{','null','[]'])assert.equal((await f.request('/api/login',{raw})).status,400);assert.equal((await f.request('/api/login',{raw:'a'.repeat(65537)})).status,413);});
test('CSP delivered as HTTP header and sensitive/static files protected',async()=>{const f=fixture();const r=await f.request('/',{method:'GET'});assert.equal(r.status,200);assert.equal(r.headers['cache-control'],'no-store');assert.ok(!r.headers['content-security-policy'].split('script-src ')[1].split(';')[0].includes('unsafe-inline'));for(const file of ['/.env','/server.js','/app.js','/../server.js','/%2e%2e/server.js','/tax.js'])assert.equal((await f.request(file,{method:'GET'})).status,404);assert.equal((await f.request('/index.js',{method:'GET'})).status,200);});
test('no executable inline scripts, handlers or unsafe DOM interpolations added',()=>{for(const name of ['home','index','login','signup']){const html=fs.readFileSync(path.join(__dirname,'..',name+'.html'),'utf8');assert.doesNotMatch(html,/<script\s*>|\bon(?:click|submit|change)\s*=/i);const js=fs.readFileSync(path.join(__dirname,'..',name+'.js'),'utf8');assert.doesNotMatch(js,/onclick\s*=\s*"/);}});
test('signup complexity and enumeration response; login dummy verification and rotation',async()=>{
 const f=fixture(), body={name:'Test',email:'User@example.com',password:'Example!Password123'};
 assert.equal((await f.request('/api/signup',{body:{...body,password:'abcdefghijkl'}})).status,400);
 const first=await f.request('/api/signup',{body}), duplicate=await f.request('/api/signup',{body});assert.equal(first.body,duplicate.body);assert.equal(first.status,200);
 const bad=await f.request('/api/login',{body:{email:'missing@example.com',password:'wrong'}});assert.equal(bad.status,401);assert.ok(f.hashes.includes('dummy'));
 const prior=f.sessions.create(1);const login=await f.request('/api/login',{body,headers:{cookie:`session_id=${prior}`}});assert.equal(login.status,200);assert.equal(f.sessions.get(prior),null);assert.match(login.headers['set-cookie'][0],/HttpOnly; Secure; SameSite=Strict/);
});
test('account rate limit works across distinct IP addresses',async()=>{const f=fixture();let response;for(let i=0;i<11;i++)response=await f.request('/api/login',{ip:`10.0.0.${i}`,body:{email:'test@example.com',password:'wrong'}});assert.equal(response.status,429);});
test('checkout requires ownership cookie and verified address; ignores client price',async()=>{
 const f=fixture();assert.equal((await f.request('/api/create-payment-intent',{body:checkout()})).status,409);
 assert.equal((await f.request('/api/create-payment-intent',{body:{...checkout(),customer:{...customer,state:'CA'}},headers:guest})).status,400);
 assert.equal((await f.request('/api/create-payment-intent',{body:{...checkout(),items:[{name:'__proto__'}]},headers:guest})).status,400);
 assert.equal((await f.request('/api/create-payment-intent',{body:{...checkout(),items:Array(101).fill({name:'Organic Ashwagandha'})},headers:guest})).status,400);
 const r=await f.request('/api/create-payment-intent',{body:checkout(),headers:guest});assert.equal(r.status,200);assert.equal(r.json().total,1.09);assert.equal([...f.intents.values()][0].metadata.guestHash,S.hash(token));
});
test('same payment attempt reuses intent; changed parameters conflict',async()=>{const f=fixture(),body=checkout();for(let i=0;i<2;i++)assert.equal((await f.request('/api/create-payment-intent',{body,headers:guest})).status,200);assert.equal(f.intents.size,1);const r=await f.request('/api/create-payment-intent',{body:{...body,items:[...body.items,...body.items]},headers:guest});assert.equal(r.status,409);});
test('payment ownership, status, amount and order idempotency',async()=>{
 const f=fixture();await f.request('/api/create-payment-intent',{body:checkout(),headers:guest});const payment=[...f.intents.values()][0],body={paymentIntentId:payment.id};
 assert.equal((await f.request('/api/place-order',{body,headers:{cookie:`checkout_id=${'a'.repeat(64)}`}})).status,403);
 assert.equal((await f.request('/api/place-order',{body,headers:guest})).status,400);
 payment.status='succeeded';payment.amount_received=payment.amount-1;assert.equal((await f.request('/api/place-order',{body,headers:guest})).status,400);
 payment.amount_received=payment.amount;const results=await Promise.all([f.request('/api/place-order',{body,headers:guest}),f.request('/api/place-order',{body,headers:guest})]);assert.ok(results.every(r=>r.status===200));assert.equal(results[0].body,results[1].body);assert.equal(f.orders.size,1);
});
test('real Stripe webhook signatures reject tampering/expired timestamps and replay once',async()=>{
 const f=fixture();await f.request('/api/create-payment-intent',{body:checkout(),headers:guest});const payment=[...f.intents.values()][0];payment.status='succeeded';payment.amount_received=payment.amount;
 const raw=JSON.stringify({id:'evt_test',type:'payment_intent.succeeded',data:{object:payment}});
 const signature=f.stripe.webhooks.generateTestHeaderString({payload:raw,secret:config.webhookSecret});
 const headers={origin:'', 'stripe-signature':signature};
 assert.equal((await f.request('/api/stripe-webhook',{raw:raw+' ',headers})).status,400);
 const stale=f.stripe.webhooks.generateTestHeaderString({payload:raw,secret:config.webhookSecret,timestamp:Math.floor(Date.now()/1000)-600});
 assert.equal((await f.request('/api/stripe-webhook',{raw,headers:{...headers,'stripe-signature':stale}})).status,400);
 for(let i=0;i<2;i++)assert.equal((await f.request('/api/stripe-webhook',{raw,headers})).status,200);assert.equal(f.orders.size,1);
});
test('structured logs do not include submitted credentials or cookies',async()=>{const f=fixture();await f.request('/api/login',{body:{email:'private@example.com',password:'Secret123!'},headers:guest});const logs=JSON.stringify(f.logs);assert.ok(!logs.includes('Secret123!'));assert.ok(!logs.includes('private@example.com'));assert.ok(!logs.includes(token));assert.ok(f.logs.every(l=>l.requestId&&l.timestamp));});
test('startup rejects missing config, root and unsafe origins',()=>{assert.throws(()=>configuration({}));const env={DB_HOST:'localhost',DB_USER:'shop',DB_PASSWORD:'example',DB_NAME:'shop',APP_ORIGIN:'https://shop.example',STRIPE_SECRET_KEY:'sk_test',STRIPE_PUBLISHABLE_KEY:'pk_test',STRIPE_WEBHOOK_SECRET:'whsec_test'};assert.equal(configuration(env).origin,env.APP_ORIGIN);assert.throws(()=>configuration({...env,DB_USER:'root'}));assert.throws(()=>configuration({...env,APP_ORIGIN:'http://shop.example'}));assert.throws(()=>configuration({...env,APP_ORIGIN:'https://shop.example/'}));});
test('startup rejects missing or composite uniqueness constraints',async()=>{await assert.rejects(verifySchema({execute:async()=>[[]]}));const rows=[{TABLE_NAME:'users',INDEX_NAME:'email',NON_UNIQUE:0,COLUMN_NAME:'email',SUB_PART:null},{TABLE_NAME:'users',INDEX_NAME:'email',NON_UNIQUE:0,COLUMN_NAME:'name',SUB_PART:null}];await assert.rejects(verifySchema({execute:async()=>[rows]}));});
