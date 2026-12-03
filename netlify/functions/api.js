const crypto = require('node:crypto');
const { initializeApp, cert, getApps } = require('firebase-admin/app');
const { getFirestore } = require('firebase-admin/firestore');
const reply = (statusCode, data, headers = {}) => ({ statusCode, headers: { 'Content-Type': 'application/json', 'Cache-Control': 'no-store', ...headers }, body: JSON.stringify(data) });
function signature(value, password) { return crypto.createHmac('sha256', password).update(value).digest('hex'); }
function same(a, b) { const x=Buffer.from(a),y=Buffer.from(b); return x.length===y.length && crypto.timingSafeEqual(x,y); }
exports.handler = async (event) => {
  const password=process.env.SITE_PASSWORD;
  if (!password || password.length < 8) return reply(503,{error:'Site password is not configured.'});
  let body={}; try { body=event.body ? JSON.parse(event.body) : {}; } catch { return reply(400,{error:'Invalid request.'}); }
  if (event.httpMethod==='POST' && body.action==='login') {
    if (typeof body.password !== 'string' || !same(body.password,password)) return reply(401,{error:'Incorrect password.'});
    const expiry=String(Date.now()+12*60*60*1000), token=expiry+'.'+signature(expiry,password);
    return reply(200,{ok:true},{'Set-Cookie':`hh_session=${token}; Path=/; HttpOnly; Secure; SameSite=Strict; Max-Age=43200`});
  }
  const token=(event.headers.cookie||'').split(';').map(x=>x.trim()).find(x=>x.startsWith('hh_session='))?.slice(11)||'';
  const [expiry,mac]=token.split('.');
  if (!expiry || !mac || !/^\d+$/.test(expiry) || Number(expiry)<Date.now() || !same(mac,signature(expiry,password))) return reply(401,{error:'Please enter the site password.'});
  try {
    if (!getApps().length) { let raw=(process.env.FIREBASE_SERVICE_ACCOUNT || '').trim(); if (raw.startsWith('"type"')) raw='{'+raw; initializeApp({credential:cert(JSON.parse(raw))}); }
    const db=getFirestore();
    if (event.httpMethod==='GET') {
      const date=event.queryStringParameters?.date;
      if (!/^\d{4}-\d{2}-\d{2}$/.test(date||'')) return reply(400,{error:'Invalid date.'});
      const [rs,bs]=await Promise.all([db.collection('rooms').get(),db.collection('bookings').where('date','==',date).get()]);
      return reply(200,{rooms:rs.docs.map(d=>d.id),bookings:bs.docs.map(d=>d.data())});
    }
    if (event.httpMethod!=='POST') return reply(405,{error:'Method not allowed.'});
    if (body.action==='room') {
      const room=body.room; if(typeof room!=='string'||!/^[A-Z0-9 .-]{1,30}$/.test(room))return reply(400,{error:'Invalid room.'});
      await db.collection('rooms').doc(room).set({name:room});return reply(200,{ok:true});
    }
    if (body.action==='book') {
      const {date,room,time,interviewer,interviewees}=body; const d=new Date(date+'T12:00:00Z');
      const today=new Intl.DateTimeFormat('en-CA',{timeZone:'Asia/Kuala_Lumpur',year:'numeric',month:'2-digit',day:'2-digit'}).format(new Date());
      if(!/^\d{4}-\d{2}-\d{2}$/.test(date||'')||isNaN(d)||d.toISOString().slice(0,10)!==date||date<today||d.getUTCDay()===0||d.getUTCDay()===6||typeof room!=='string'||!/^[A-Z0-9 .-]{1,30}$/.test(room)||!/^((1[0-6]):(00|20|40)|17:00)$/.test(time||'')||typeof interviewer!=='string'||!interviewer.trim()||interviewer.trim().length>100||!Number.isInteger(interviewees)||interviewees<1||interviewees>100) return reply(400,{error:'Invalid booking details.'});
      if(!['HH1.0','HH3.0'].includes(room) && !(await db.collection('rooms').doc(room).get()).exists)return reply(400,{error:'Room not found.'});
      try { await db.collection('bookings').doc(`${date}_${room}_${time}`).create({date,room,time,interviewer:interviewer.trim(),interviewees}); } catch(e) { if(e.code===6)return reply(409,{error:'This slot has already been booked.'});throw e; }
      return reply(200,{ok:true});
    }
    return reply(400,{error:'Unknown action.'});
  } catch(e) { console.error('Database request failed',e.message);return reply(500,{error:'Database unavailable. Check the Netlify Firebase service-account configuration.'}); }
};
