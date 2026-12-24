const {randomBytes,createHash,createCipheriv,createDecipheriv}=require('node:crypto')
const owner='Cercis0428', repo='/repos/'+owner+'/jianxian-yueni', file=repo+'/contents/saves/yueni.json'
const random=()=>randomBytes(32).toString('base64url')
const hash=x=>createHash('sha256').update(x).digest()
module.exports=async function handler(req,res){
  res.setHeader('Cache-Control','private, no-store')
  res.setHeader('Referrer-Policy','no-referrer')
  res.setHeader('X-Content-Type-Options','nosniff')
  const reply=(code,obj)=>res.status(code).json(obj)
  const {YUENI_CLIENT_ID:id,YUENI_CLIENT_SECRET:secret,VERCEL_PROJECT_PRODUCTION_URL:host}=process.env
  if(!id||!secret||!host)return reply(503,{error:'setup'})
  if(req.headers.host!==host)return reply(403,{error:'origin'})
  const origin='https://'+host, redirect_uri=origin+'/api/sync',url=new URL(req.url,origin)
  const back=to=>{res.writeHead(303,{Location:to});res.end()}
  const cookies=[]
  function set(name,data,life){
    const iv=randomBytes(12),c=createCipheriv('aes-256-gcm',hash(secret+'|yueni|'+name),iv)
    const msg=c.update(JSON.stringify({...data,expires:Date.now()+life*1000}))
    const value=Buffer.concat([iv,msg,c.final(),c.getAuthTag()]).toString('base64url')
    cookies.push('__Host-yueni-'+name+'='+value+'; Path=/; Max-Age='+life+'; HttpOnly; Secure; SameSite=Lax')
    res.setHeader('Set-Cookie',cookies)
  }
  function read(name){
    try{
      const b=Buffer.from(req.cookies['__Host-yueni-'+name],'base64url')
      const d=createDecipheriv('aes-256-gcm',hash(secret+'|yueni|'+name),b.subarray(0,12))
      d.setAuthTag(b.subarray(-16))
      const o=JSON.parse(Buffer.concat([d.update(b.subarray(12,-16)),d.final()]))
      return o.expires>Date.now()?o:null
    }catch{return null}
  }
  const get=req.method==='GET',op=url.searchParams.get('op')
  const gh=(token,path,body)=>fetch('https://api.github.com'+path,{
    method:body?'PUT':'GET',headers:{Authorization:'Bearer '+token,Accept:'application/vnd.github+json','User-Agent':'yueni-sync','Content-Type':'application/json'},
    redirect:'error',signal:AbortSignal.timeout(10000),body:body?JSON.stringify(body):undefined})
  try{
    if(get&&op==='login'){
      const state=random(),v=random()
      set('flow',{state,v},600)
      return back('https://github.com/login/oauth/authorize?'+new URLSearchParams({client_id:id,state,redirect_uri,code_challenge:hash(v).toString('base64url'),code_challenge_method:'S256'}))
    }
    if(get&&url.searchParams.has('state')){
      const f=read('flow'),code=url.searchParams.get('code')
      set('flow',{},0)
      if(!code||!f||f.state!==url.searchParams.get('state'))return back('/?sync=denied')
      const auth=await fetch('https://github.com/login/oauth/access_token',{method:'POST',redirect:'error',headers:{Accept:'application/json'},body:new URLSearchParams({client_id:id,client_secret:secret,redirect_uri,code,code_verifier:f.v}),signal:AbortSignal.timeout(10000)})
      const t=await auth.json()
      if(!t.access_token)return back('/?sync=denied')
      const user=await gh(t.access_token,'/user')
      if(!user.ok||(await user.json()).login!==owner)return back('/?sync=owner')
      set('login',{token:t.access_token},Math.min(28800,t.expires_in||28800))
      return back('/')
    }
    if(!get&&(req.method!=='POST'||req.headers.origin!==origin||req.headers['x-yueni']!=='1'||!req.headers['content-type']?.startsWith('application/json')))return reply(403,{})
    if(!get&&op==='logout'){set('login',{},0);return reply(200,{ok:true})}
    const session=read('login')
    if(!session)return reply(401,{})
    const call=(path,body)=>gh(session.token,path,body)
    const r=await call(repo)
    if(!r.ok)return reply(r.status===401?401:403,{})
    const meta=await r.json()
    if(!meta.private||meta.full_name!==owner+'/jianxian-yueni')return reply(403,{})
    if(get){
      const a=await call(file+'?ref=main')
      if(a.status===404)return reply(200,{remote:null})
      if(!a.ok)return reply(a.status,{})
      const x=await a.json()
      if(x.type!=='file'||x.size>130000||x.encoding!=='base64')return reply(422,{})
      return reply(200,{remote:{sha:x.sha,state:JSON.parse(Buffer.from(x.content,'base64').toString())}})
    }
    const {state,sha}=req.body||{}
    if(!state||!Number.isInteger(state.hp)||!Number.isInteger(state.lv)||!(sha===null||typeof sha==='string'&&/^[0-9a-f]{40}$/.test(sha)))return reply(400,{})
    const bytes=Buffer.from(JSON.stringify(state,null,2))
    if(bytes.length>130000)return reply(413,{})
    const a=await call(file,{message:'同步柳月霓角色状态',branch:'main',content:bytes.toString('base64'),...(sha?{sha}:{})})
    if(!a.ok)return reply(a.status===422?409:a.status,{})
    return reply(200,{sha:(await a.json()).content.sha})
  }catch{return reply(502,{error:'github'})}
}
