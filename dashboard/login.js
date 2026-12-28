document.getElementById('login-form').addEventListener('submit',async event=>{
  event.preventDefault();const button=document.getElementById('login-button');button.disabled=true;
  try {
    const session=await Family.api('/auth/login',{method:'POST',body:{username:document.getElementById('username').value.trim(),password:document.getElementById('password').value}});
    document.getElementById('password').value='';
    location.href=session.role==='child-view'?'kid.html':'index.html';
  } catch(error) {Family.banner(error.message,true);}finally{button.disabled=false;}
});
