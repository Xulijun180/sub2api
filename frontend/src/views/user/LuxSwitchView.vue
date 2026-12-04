<template>
 <main class="lux">
  <section>
   <header><span>◆</span> LUX-Code</header>
   <template v-if="consent">
    <h1>允许 LUX-Switch 登录？</h1>
    <p>正在使用 <b>{{ auth.user?.email }}</b> 授权这台电脑。</p>
    <template v-if="valid">
     <ul><li>查看个人资料、余额和使用统计</li><li>查看模型、分组、渠道状态和订单</li><li v-if="keys"><b>查看、创建并读取 API 密钥，用于配置本机 Agent</b></li></ul>
     <p v-if="keys">授权有效期 30 天。导入会将所选密钥写入本机个人配置，使用模型将消耗账户额度。撤销授权不会禁用已导入的密钥。</p>
     <p v-else>只读授权，有效期 30 天。应用无法创建密钥、支付或修改账户。</p>
     <p class="hint">仅当你刚在这台电脑上发起登录时才允许。你可以随时在个人设置里撤销授权。</p>
     <div class="actions">
      <button :disabled="busy" @click="decide(false)">取消</button>
      <button class="primary" :disabled="busy || !auth.user" @click="decide(true)">允许并登录</button>
     </div>
    </template>
    <p v-else>请求无效，请返回 LUX-Switch 重新发起登录。</p>
   </template>
   <template v-else>
    <h1>已授权的设备</h1>
    <p>撤销后，对应的 LUX-Switch 需要重新登录。浏览器登录不受影响。</p>
    <p v-if="busy">正在处理…</p>
    <p v-else-if="!devices.length && !error">暂无设备</p>
    <article v-for="d in devices" :key="d.id">
     <div><b>LUX-Switch · {{ d.id.slice(0,6) }}</b><br>授权于 {{ date(d.created) }}<br>到期于 {{ date(d.expires) }}</div>
     <button :disabled="busy" @click="revoke(d.id)">撤销</button>
    </article>
    <RouterLink to="/profile">返回个人设置</RouterLink>
   </template>
   <p v-if="error" role="alert">{{ error }}</p>
  </section>
 </main>
</template>
<script setup lang="ts">
import { ref, onMounted } from 'vue'
import { useRoute } from 'vue-router'
import { useAuthStore } from '@/stores/auth'
import { apiClient } from '@/api/client'
const auth=useAuthStore()
const route=useRoute()
const consent=route.path==='/lux/authorize'
const query=route.fullPath.split('?')[1]?.split('#')[0] || ''
const q=new URLSearchParams(query)
const keys=q.get('scope')==='openid profile email lux.read lux.keys'
const cb=q.get('redirect_uri') || ''
const port=cb.match(/^http:\/\/127\.0\.0\.1:([1-9]\d{3,4})\/lux\/callback$/)?.[1]
const valid=window.top===window.self && Number(port)>=1024 && Number(port)<=65535 &&
 q.get('client_id')==='lux-switch' && (keys || q.get('scope')==='openid profile email lux.read') &&
 q.get('response_type')==='code' && q.get('code_challenge_method')==='S256' &&
 ['nonce','state','code_challenge'].every(k=>/^[A-Za-z0-9_-]{43}$/.test(q.get(k)||''))
const busy=ref(false),error=ref('')
type Device={id:string;created:number;expires:number}
const devices=ref<Device[]>([])
const date=(t:number)=>new Date(t*1000).toLocaleString()
async function decide(allow:boolean){
 if(!valid||busy.value)return
 busy.value=true
 try{
 const {data}=await apiClient.post<{redirect:string}>('/lux/panel/authorize',{query,allow,account:auth.user?.id})
 if(!data.redirect.startsWith(cb+'?'))throw new Error()
 window.location.replace(data.redirect)
 }catch{error.value='授权未完成，请返回应用重试。';busy.value=false}
}
async function revoke(id:string){
 busy.value=true;error.value=''
 try{await apiClient.delete('/lux/panel/devices/'+encodeURIComponent(id));devices.value=devices.value.filter(d=>d.id!==id)}
 catch{error.value='未能撤销，请刷新重试。'}finally{busy.value=false}
}
onMounted(async()=>{
 if(consent)return
 busy.value=true
 try{devices.value=(await apiClient.get<Device[]>('/lux/panel/devices')).data}
 catch{error.value='暂时无法获取授权列表。'}finally{busy.value=false}
})
</script>
<style scoped>
.lux{display:grid;place-items:center;min-height:100dvh;background:#f4f3fb;color:#25253c;padding:20px}
section{width:min(100%,460px);padding:36px;border:1px solid #e8e6f3;background:white;border-radius:22px;box-shadow:0 12px 52px #3023720c}
header{font-size:18px;font-weight:700}header span,a{color:#6741d5}
h1{font-weight:700;font-size:24px;margin:26px 0 10px}
p,ul,article{font-size:14px;line-height:1.8;color:#575974;overflow-wrap:anywhere;margin:14px 0}
ul{background:#f5f3ff;padding:18px 20px 18px 34px;border-radius:12px;list-style:disc}
.hint{font-size:13px;color:#77798d}
.actions,article{display:flex;align-items:center;gap:12px;justify-content:space-between;margin-top:22px}
button{padding:11px 20px;border-radius:10px;border:1px solid #e3e1ee;font-weight:600}
.primary{background:#6944dc;color:white;flex:1}
button:disabled{opacity:.55}
[role=alert]{color:#ae3244}
</style>
