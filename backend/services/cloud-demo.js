const crypto=require('node:crypto');
const bcrypt=require('bcryptjs');
if(process.env.DB_PATH!=='/data/valthera.db')throw Error('Cloud database required');
const db=require('../database/db');
try {
 db.exec('BEGIN IMMEDIATE');
 const count=t=>db.prepare('SELECT COUNT(*) AS n FROM '+t).get().n;
 const tables=['incidents','bank_accounts','fraud_transactions','bank_transactions','security_simulations','risks'];
 const marker=db.prepare('SELECT id FROM audit_logs WHERE action=?').get('Synthetic portfolio dataset v1 initialized');
 if(!marker){
  if(tables.some(t=>count(t)!==0))throw Error('Existing operational records: refusing automatic seed');
  const insert=(table,fields,values)=>db.prepare('INSERT INTO '+table+' ('+fields.join(',')+') VALUES ('+fields.map(()=>'?').join(',')+')').run(...values).lastInsertRowid;
  const ref=(p,n,w)=>p+String(n).padStart(w,'0');
  const date=n=>new Date(Date.now()-(30-n)*86400000).toISOString();
  const admin=db.prepare('SELECT id FROM users WHERE email=?').get('admin@valthera.test');
  if(!admin)throw Error('Administrator missing');
  const ids=[];
  const titles=['Unauthorized privilege change','Suspicious international transfer','Account takeover simulation','Phishing simulation','Unusual device login','Repeated login failures','Access policy violation','Suspicious recipient','Data access anomaly','Endpoint alert','Email filtering alert','Identity verification alert','Monitoring gap','Backup validation alert','Security policy review'];
  for(let i=0;i<15;i++)ids.push(insert('incidents',['reference','title','description','severity','department','status','created_by','created_at'],[ref('INC-',i+1,3),titles[i],'Synthetic educational case; no real customer or attack.',['CRITICAL','HIGH','MEDIUM','LOW'][i%4],i===1?'Financial Security':'Cyber Defense',i>=10?'Resolved':'Registered',admin.id,date(i)]));
  const accounts=[];
  for(let i=0;i<10;i++){
   const balance=(i+1)*200000;
   accounts.push(insert('bank_accounts',['reference','customer_name','iban','account_type','balance_cents','status','created_at'],[ref('ACC-',i+1,6),'VALTHERA Demo Customer '+(i+1),ref('DEMO-VLTH-',i+1,12),i%2?'Business':'Personal',balance,'ACTIVE',date(i)]));
   insert('bank_transactions',['reference','destination_account','operation_type','amount_cents','status','created_at'],[ref('BNK-TX-',i+1,6),accounts[i],'INITIAL FUNDING',balance,'COMPLETED',date(i)]);
  }
  for(let i=0;i<30;i++){
   const k=i%5;const score=[0,25,40,55,95][k];const amount=[15000,600000,2100000,3000000,5000000][k];
   insert('fraud_transactions',['reference','customer_reference','amount_cents','transaction_type','risk_score','risk_level','status','risk_indicators','verification_stage','incident_id','created_at'],[ref('TX-',i+1,4),ref('CUS-',i+1,3),amount,'Bank Transfer',score,['LOW','LOW','MEDIUM','HIGH','CRITICAL'][k],['APPROVED','APPROVED','WARNING','ON HOLD','BLOCKED'][k],JSON.stringify([[],['High transaction amount'],['Very high transaction amount'],['Very high transaction amount','New recipient'],['Very high transaction amount','Unknown device','Unusual country']][k]),0,k===4?ids[(i/5|0)]:null,date(i)]);
  }
  for(let i=0;i<10;i++)insert('security_simulations',['reference','scenario','target','severity','result','incident_id','created_at'],[ref('SIM-',i+1,4),['Brute Force','Account Takeover','Privilege Escalation','Phishing','Financial Fraud'][i%5],['Authentication Server','Digital Banking System','Administrative Portal','Corporate Email System','Financial Database'][i%5],i%2?'CRITICAL':'HIGH',i<6?'MITIGATED':i<8?'DETECTED':'UNDETECTED',i>=6?ids[i]:null,date(i)]);
  for(let i=0;i<8;i++)insert('risks',['reference','title','category','owner','description','likelihood','impact','residual_likelihood','residual_impact','treatment','strategy','cost_cents','status','incident_id','notes'],[ref('RSK-',i+1,4),['Access control','Financial fraud','Logging coverage','Backup recovery','Email security','Endpoint security','Identity management','Incident response'][i],'Cybersecurity','Security Manager','Synthetic portfolio risk',5-i%3,4,i<2?2:5-i%3,i<2?2:4,'Review and strengthen controls','Mitigate',[350000,500000,450000,300000,200000,150000,0,0][i],i<2?'MITIGATED':'OPEN',ids[i],i<2?'Synthetic completed treatment':null]);
  insert('audit_logs',['role','module','action'],['SYSTEM','Demo Initialization','Synthetic portfolio dataset v1 initialized']);
 }
 const roles=db.prepare('SELECT id,name FROM roles').all();
 const names={'Junior Analyst':'junior','Senior Analyst':'senior','Independent Auditor':'auditor','Security Manager':'security','Chief Information Security Officer':'ciso','Fraud Analyst':'fraud','Financial Director':'finance','Risk Manager':'risk','Red Team Operator':'redteam','Blue Team Operator':'blueteam','Customer':'customer'};
 const add=db.prepare('INSERT INTO users(full_name,email,password_hash,role_id,active) VALUES(?,?,?,?,?)');
 const exists=email=>db.prepare('SELECT id FROM users WHERE email=?').get(email);
 for(const r of roles){if(!names[r.name])continue;const email=names[r.name]+'@valthera.test';if(!exists(email))add.run('VALTHERA '+r.name,email,bcrypt.hashSync(crypto.randomBytes(32).toString('base64url'),12),r.id,0);}
 if(!exists('demo@valthera.test')){
  const password=process.env.CLOUD_DEMO_PASSWORD;
  if(!password||password.length<20||Buffer.byteLength(password)>72)throw Error('CLOUD_DEMO_PASSWORD required for first initialization');
  add.run('VALTHERA Portfolio Viewer','demo@valthera.test',bcrypt.hashSync(password,12),roles.find(r=>r.name==='Independent Auditor').id,1);
 }
 if(db.prepare('PRAGMA foreign_key_check').all().length)throw Error('Foreign key check failed');
 db.exec('COMMIT');console.log('[VALTHERA] Synthetic demo ready.');
}catch(e){db.exec('ROLLBACK');throw e;}finally{db.close();}
