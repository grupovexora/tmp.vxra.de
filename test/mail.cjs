const assert=require('node:assert/strict')
const {createHmac}=require('node:crypto')
process.env.RESEND_API_KEY='test'
process.env.MAIL_OWNER_KEY='private'.repeat(5)
const mail=require('../api/mail.js')
let recent=[],byAddress=[],detail,forbidden=false
global.fetch=async url=>{
 const u=new URL(url)
 if(forbidden)return Response.json({name:'restricted_api_key'},{status:401})
 if(u.pathname==='/domains')return Response.json({data:[{name:'tmp.vxra.de',id:'local'}]})
 if(u.pathname==='/domains/local')return Response.json({capabilities:{receiving:'enabled'},records:[{type:'MX',record:'Receiving',status:'verified'}]})
 if(u.pathname==='/emails/receiving')return Response.json({data:u.searchParams.has('to')?byAddress:recent})
 return Response.json(detail)
}
async function send(body,status=200){
 let response,code=200
 await mail({method:'POST',headers:{'x-mail':'1'},body},{setHeader(){},status(n){code=n;return this},json(d){response=d}})
 assert.equal(code,status,JSON.stringify(response))
 return response
}
async function test(){
 const a=await send({action:'new'}), b=await send({action:'new',mode:'prefix',alias:'Lex'})
 assert.match(b.address,/^lex--[a-f0-9]{12}@tmp\.vxra\.de$/)
 const owner={action:'new',mode:'exact',alias:'Lex@tmp.vxra.de'}
 await send(owner,403)
 const x=await send({...owner,password:process.env.MAIL_OWNER_KEY})
 assert.equal(x.address,'lex@tmp.vxra.de')
 await send({...owner,alias:'bad@other.test',password:process.env.MAIL_OWNER_KEY},400)
 await send({action:'list',token:a.token.replace(a.address,b.address)},401)
 const id='b'.repeat(36),msg={to:[a.address],id,subject:'demo',from:'sender',created_at:new Date().toISOString(),text:'hello'}
 recent=[{...msg,to:['Lex <'+a.address.toUpperCase()+'>'],created_at:msg.created_at.replace('T',' ').replace('Z','123+00')},{...msg,id:'c'.repeat(36),to:[b.address],subject:'secret'}]
 const list=await send({action:'list',token:a.token})
 assert.deepEqual(list.map(m=>m.subject),['demo'])
 assert.equal(list[0].text,undefined)
 detail=recent[0]
 assert.equal((await send({action:'read',token:a.token,id})).body,'hello')
 await send({action:'read',token:b.token,id},404)
 const payload=a.address+'|'+a.expires
 const legacy=payload+'|'+createHmac('sha256','test').update('vexora-inbox-v1:'+payload).digest('hex')
 byAddress=[msg]
 assert.equal((await send({action:'list',token:legacy})).length,1)
 assert.equal((await send({action:'refresh',token:a.token})).length,1)
 assert.match((await send({action:'check',token:a.token})).report,/D4.*B2/s)
 recent=[]
 for(const [date,issue] of [['bad','B3'],['2000-01-01T01:00:00Z','B1']]){
 byAddress=[{...msg,created_at:date}]
 assert.ok((await send({action:'list',token:a.token},409)).error.includes(issue))
 }
 byAddress=[{...msg,to:[x.address],created_at:new Date(Date.now()-30000).toISOString()}]
 assert.equal((await send({action:'list',token:x.token})).length,1)
 forbidden=true
 assert.match((await send({action:'list',token:x.token},502)).error,/permisos/)
 console.log('OK')
}
test().catch(e=>{console.error(e);process.exitCode=1})
