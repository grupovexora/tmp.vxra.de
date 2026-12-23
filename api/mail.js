const {randomBytes,createHmac,timingSafeEqual}=require('node:crypto')
module.exports=async(req,res)=>{
 res.setHeader('Cache-Control','private, no-store')
 const fail=(status,error)=>res.status(status).json({error})
 if(req.method!=='POST'||req.headers['x-mail']!=='1')return fail(400,'Solicitud inválida')
 const key=process.env.RESEND_API_KEY
 if(!key)return fail(503,'Falta configurar RESEND_API_KEY en Vercel.')
 const sign=s=>createHmac('sha256',key).update('vexora-inbox-v1:'+s).digest('hex')
 const {action,token,id}=req.body||{}
 if(action==='new'){
  const address=randomBytes(7).toString('hex')+'@tmp.vxra.de',expires=Date.now()+3600000
  const payload=address+'|'+expires
  return res.json({address,expires,token:payload+'|'+sign(payload)})
 }
 const [address,end,mac]=String(token).split('|')
 if(!/^[a-f0-9]{64}$/.test(mac)||!timingSafeEqual(Buffer.from(mac),Buffer.from(sign(address+'|'+end)))||!(Number(end)>Date.now()))return fail(401,'Sesión vencida. Crea otra dirección.')
 const detail=action==='read'
 if(detail&&!/^[a-f0-9-]{36}$/i.test(String(id)))return fail(400,'Identificador incorrecto')
 try{
  const path=detail?'/'+id:'?'+new URLSearchParams({to:address,limit:50})
  const r=await fetch('https://api.resend.com/emails/receiving'+path,{headers:{Authorization:'Bearer '+key,'User-Agent':'VeXoraMail/2'},signal:AbortSignal.timeout(9000)})
  if(!r.ok)return fail(r.status===429?429:502,r.status===429?'Demasiadas consultas. Intenta más tarde.':'Resend no respondió correctamente. Revisa la clave y los permisos.')
  const data=await r.json()
  const mine=m=>Array.isArray(m.to)&&m.to.includes(address)&&Date.parse(m.created_at)>=Number(end)-3600000
  const meta=({id,subject,from,created_at})=>({id,subject,from,created_at})
  if(!detail)return res.json(data.data.filter(mine).map(meta))
  if(!mine(data))return fail(404,'Mensaje no disponible')
  const body=data.text?.trim()||data.html?.replace(/<(script|style)\b[^>]*>[\s\S]*?<\/\1>/gi,'').replace(/<[^>]*>/g,' ').replace(/\s+/g,' ')||'Sin texto disponible'
  return res.json({...meta(data),body:body.slice(0,60000)})
 }catch{return fail(502,'No se pudo consultar Resend. Vuelve a intentar.')}
}
