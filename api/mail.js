const {randomBytes,createHmac,timingSafeEqual}=require('node:crypto')
module.exports=async(req,res)=>{
 res.setHeader('Cache-Control','private, no-store')
 const fail=(status,error)=>res.status(status).json({error})
 if(req.method!=='POST'||req.headers['x-mail']!=='1')return fail(400,'Solicitud inválida')
 const key=process.env.RESEND_API_KEY?.trim()
 if(!key)return fail(503,'Falta configurar RESEND_API_KEY en Vercel.')
 const sign=s=>createHmac('sha256',key).update('vexora-inbox-v1:'+s).digest('hex')
 const {action,token,id}=req.body||{}
 const owner=process.env.MAIL_OWNER_KEY?.trim()
 const enabled=!!owner&&owner.length>=24&&owner!==key
 if(action==='new'){
  const {mode='random',alias='',password=''}=req.body
  if(!['random','exact','prefix'].includes(mode)||typeof alias!=='string'||alias.length>80)return fail(400,'Solicitud incorrecta')
  const name=alias.trim().toLowerCase().replace(/@tmp\.vxra\.de$/,'')
  if(mode!=='random'&&(!/^[a-z0-9][a-z0-9._-]{0,22}[a-z0-9]$/.test(name)||name.includes('..')))
   return fail(400,'Usa de 2 a 24 letras sin tildes, números o . _ - en el interior, sin puntos seguidos.')
  if(mode==='exact'){
   if(!enabled)return fail(503,'Configura MAIL_OWNER_KEY con 24 caracteres o más en Vercel y vuelve a desplegar.')
   if(typeof password!=='string'||password.length>512||!timingSafeEqual(Buffer.from(sign(password)),Buffer.from(sign(owner))))return fail(403,'Clave privada incorrecta.')
   if(/^[a-f0-9]{14}$/.test(name)||name.includes('--'))return fail(400,'Ese formato está reservado para buzones automáticos.')
  }
  const local=mode==='exact'?name:mode==='prefix'?name+'--'+randomBytes(6).toString('hex'):randomBytes(7).toString('hex')
  const address=local+'@tmp.vxra.de',expires=Date.now()+3600000
  const payload=address+'|'+expires+'|'+mode
  const signature=sign(payload+(mode==='exact'?'|'+owner:''))
  return res.json({address,expires,mode,token:payload+'|'+signature})
 }
 const parts=String(token).split('|')
 const legacy=parts.length===3
 if(legacy)parts.splice(2,0,'random')
 const [address,end,mode,mac]=parts
 if(!['random','prefix','exact'].includes(mode)||(mode==='exact'&&!enabled)||!/^[-a-z0-9._]+@tmp\.vxra\.de$/.test(address))return fail(401,'Sesión inválida.')
 const expected=legacy?sign(address+'|'+end):sign(address+'|'+end+'|'+mode+(mode==='exact'?'|'+owner:''))
 if(!/^[a-f0-9]{64}$/.test(mac)||!timingSafeEqual(Buffer.from(mac),Buffer.from(expected))||!(Number(end)>Date.now()))return fail(401,'Sesión vencida. Abre otra dirección.')
 const detail=action==='read'
 if(detail&&!/^[a-f0-9-]{36}$/i.test(String(id)))return fail(400,'Identificador incorrecto')
 try{
  const diagnostic=action==='check'
  const request=async path=>{
   const r=await fetch('https://api.resend.com/'+path,{headers:{Authorization:'Bearer '+key,'User-Agent':'VeXoraMail/3'},signal:AbortSignal.timeout(6000)})
   if(!r.ok){
    const name=(await r.json().catch(()=>({})))?.name
    const reason=r.status===429?'Límite de consultas. Espera un minuto.':name==='restricted_api_key'?'La clave no permite leer. Revisa los permisos en Resend.':[401,403].includes(r.status)?'Resend rechazó la clave o sus permisos. Revisa RESEND_API_KEY en Production.':'Revisa los registros de Resend.'
    return {code:r.status,problem:'HTTP '+r.status+' · '+reason}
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
  let data=await request('emails/receiving'+path)
  if(data.problem&&(![400,422].includes(data.code)||detail))return fail(502,result+' Bandeja · '+data.problem)
  const recipient=m=>{
   const recipients=Array.isArray(m.to)?m.to:[m.to]
   return recipients.some(v=>{
    if(typeof v!=='string')return false
    const clean=v.trim().toLowerCase()
    const display=clean.match(/^[^<>,;]*<([^<>]+)>$/)
    return (display?display[1].trim():clean)===address
   })
  }
  const timestamp=m=>{
   const raw=String(m.created_at??m.createdAt??'').trim()
   const iso=raw.replace(/^(\d{4}-\d\d-\d\d) /,'$1T').replace(/(\.\d{3})\d+/,'$1').replace(/([+-]\d\d)$/,'$1:00')
   return Date.parse(iso)
  }
  const since=mode==='exact'?Date.now()-3600000:Number(end)-3600000
  const mine=m=>recipient(m)&&timestamp(m)>=since
  if(!detail){
   let messages=data.problem?[]:data.data
   if(!Array.isArray(messages))return fail(502,'Respuesta inesperada al listar correos.')
   if(data.problem||diagnostic||action==='refresh'||!messages.some(mine)){
    await new Promise(resolve=>setTimeout(resolve,650))
    const recent=await request('emails/receiving?limit=50')
    if(Array.isArray(recent.data)){
     messages=[...new Map([...messages,...recent.data].filter(recipient).map(m=>[m.id,m])).values()]
    }else if(!messages.some(mine))return fail(502,recent.problem||'No se pudo consultar la segunda lista.')
   }
   data={data:messages}
   const related=messages.filter(recipient)
   if(diagnostic){
    const count=related.filter(mine).length
    const note=count?'B2 · Mensajes visibles en esta sesión: '+count:related.some(m=>!Number.isFinite(timestamp(m)))?'B3 · Resend devolvió una fecha que no se pudo interpretar.':related.length?'B1 · La fecha no pertenece al intervalo del buzón.':'B0 · La API no devolvió coincidencias. Si el correo figura en Resend, compara el equipo de la clave en Vercel con el equipo del panel y revisa Logs → GET /emails/receiving.'
    return res.json({report:result+'\n\n'+note})
   }
   if(related.length&&!related.some(mine))return fail(409,related.some(m=>!Number.isFinite(timestamp(m)))?'B3 · Fecha no reconocida.':'B1 · Hay mensajes fuera del intervalo de acceso.')
  }
  const meta=m=>({id:m.id,subject:m.subject,from:m.from,created_at:new Date(timestamp(m)).toISOString()})
  if(!detail)return res.json(data.data.filter(mine).sort((a,b)=>timestamp(b)-timestamp(a)).slice(0,50).map(meta))
  if(!mine(data))return fail(404,'Mensaje no disponible')
  const body=data.text?.trim()||data.html?.replace(/<(script|style)\b[^>]*>[\s\S]*?<\/\1>/gi,'').replace(/<[^>]*>/g,' ').replace(/\s+/g,' ')||'Sin texto disponible'
  return res.json({...meta(data),body:body.slice(0,60000)})
 }catch{return fail(502,'No se pudo consultar Resend. Vuelve a intentar.')}
}
