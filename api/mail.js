const {randomBytes,createHmac,timingSafeEqual}=require('node:crypto')
module.exports=async(req,res)=>{
 res.setHeader('Cache-Control','private, no-store')
 const fail=(status,error)=>res.status(status).json({error})
 if(req.method!=='POST'||req.headers['x-mail']!=='1')return fail(400,'Solicitud inválida')
 const key=process.env.RESEND_API_KEY?.trim()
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
  const diagnostic=action==='check'
  const request=async path=>{
   const r=await fetch('https://api.resend.com/'+path,{headers:{Authorization:'Bearer '+key,'User-Agent':'VeXoraMail/2.1'},signal:AbortSignal.timeout(6000)})
   if(!r.ok){
    const name=(await r.json().catch(()=>({})))?.name
    const reason=r.status===429?'Límite de consultas. Espera un minuto.':name==='restricted_api_key'?'La clave no permite leer. Revisa los permisos en Resend.':[401,403].includes(r.status)?'Resend rechazó la clave o sus permisos. Revisa RESEND_API_KEY en Production.':'Revisa los registros de Resend.'
    return {problem:'HTTP '+r.status+' · '+reason}
   }
   return r.json()
  }
  let result=''
  if(diagnostic){
   const domains=await request('domains?limit=100')
   if(domains.problem)return fail(502,'Dominios · '+domains.problem)
   const d=domains.data.find(x=>x.name==='tmp.vxra.de')
   if(!d)return res.json({report:domains.has_more?'D0 · Dominio ausente en la primera página. Comprueba el equipo en Resend.':'D1 · Esta clave no ve tmp.vxra.de. Comprueba que la clave y el dominio pertenecen al mismo equipo de Resend.'})
   if(d.capabilities?.receiving==='disabled')return res.json({report:'D2 · Recepción desactivada. Activa Receiving en Resend → Domains → tmp.vxra.de.'})
   await new Promise(resolve=>setTimeout(resolve,600))
   const info=await request('domains/'+encodeURIComponent(d.id))
   if(info.problem)return fail(502,'Dominio · '+info.problem)
   const mx=info.records?.find(x=>x.type==='MX'&&(x.record?.toLowerCase()==='receiving'||x.value?.replace(/\.$/,'')==='receive.forge.rmta.net'))
   const active=(info.capabilities?.receiving??d.capabilities?.receiving)==='enabled'
   result=active&&mx?.status==='verified'?'D4 · Recepción activa y MX verificado.': 'D3 · Confirma Receiving en Resend → Domains → tmp.vxra.de. Estado MX '+(mx?.status||'sin confirmar')+'.'
   await new Promise(resolve=>setTimeout(resolve,600))
  }
  const path=detail?'/'+id:'?'+new URLSearchParams({to:address,limit:50})
  const data=await request('emails/receiving'+path)
  if(data.problem)return fail(502,result+' Bandeja · '+data.problem)
  const mine=m=>Array.isArray(m.to)&&m.to.includes(address)&&Date.parse(m.created_at)>=Number(end)-3600000
  if(diagnostic){
   const count=data.data.filter(mine).length
   const note=count?'B2 · Mensajes visibles en esta sesión: '+count:data.data.some(m=>m.to?.includes(address))?'B1 · Hay coincidencias fuera del intervalo del buzón. Comprueba la hora del mensaje.':'B0 · Consulta correcta. No se encontraron mensajes para esta dirección. Comprueba si Gmail devolvió un aviso y si el destinatario coincide.'
   return res.json({report:result+'\n\n'+note})
  }
  const meta=({id,subject,from,created_at})=>({id,subject,from,created_at})
  if(!detail)return res.json(data.data.filter(mine).map(meta))
  if(!mine(data))return fail(404,'Mensaje no disponible')
  const body=data.text?.trim()||data.html?.replace(/<(script|style)\b[^>]*>[\s\S]*?<\/\1>/gi,'').replace(/<[^>]*>/g,' ').replace(/\s+/g,' ')||'Sin texto disponible'
  return res.json({...meta(data),body:body.slice(0,60000)})
 }catch{return fail(502,'No se pudo consultar Resend. Vuelve a intentar.')}
}
