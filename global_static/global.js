const $ = id => document.getElementById(id);
let token = "", principal = null, selected = null;
function node(tag, text, cls) {
  const n=document.createElement(tag); if(text!==undefined)n.textContent=text; if(cls)n.className=cls; return n;
}
async function api(path, method="GET", body) {
  const r=await fetch(path,{method,headers:{Authorization:"Bearer "+token,...(body?{"Content-Type":"application/json"}:{})},
    ...(body?{body:JSON.stringify(body)}:{})});
  const data=await r.json(); if(!r.ok)throw Error(data.error||"Request failed"); return data;
}
function who(r){return r.actor+(r.role?" ("+r.role+")":"")+(r.outcome?" · "+r.outcome:"")}
function msg(s=""){$("message").textContent=s}
function time(t){return new Date(t*1000).toLocaleString()}
function button(label, fn, cls="secondary"){
  const b=node("button",label,cls); b.onclick=async()=>{b.disabled=true;try{await fn()}catch(e){msg(e.message)}finally{b.disabled=false}};return b;
}
function pill(level){return node("span","Level "+level,"pill l"+level)}
async function refresh(){
  if(!principal)return;
  if(["sensor","intel"].includes(principal.role)){$("queue").replaceChildren(node("p","This credential is for the integration API."));return}
  const {incidents}=await api("/api/incidents");
  const overview=await api("/api/overview");
  const tm=$("telemetry-metrics");tm.replaceChildren();
  [["Received events",overview.events],["Observed accounts",overview.accounts],["UPI events",overview.upi_events]].forEach(([label,n])=>{
    const c=node("div",undefined,"metric");c.append(node("small",label),node("strong",n));tm.append(c);
  });
  ["channels","signals","services"].forEach(key=>{
    const panel=$(key), rows=overview[key];panel.replaceChildren();
    if(!rows.length){panel.append(node("p","No telemetry received."));return}
    const max=Math.max(...rows.map(r=>r.count));
    rows.forEach(r=>{
      const line=node("div",undefined,"breakdown-row"), bar=node("progress");
      bar.max=max;bar.value=r.count;bar.setAttribute("aria-label",r.name+" event count");
      line.append(node("span",r.name),node("strong",r.count),bar);panel.append(line);
    });
  });
  const m=$("metrics");m.replaceChildren();
  [["Incidents",incidents.length],...[1,2,3].map(l=>["Level "+l,incidents.filter(i=>i.level===l).length])].forEach(([label,n])=>{
    const c=node("div",undefined,"metric");c.append(node("small",label),node("strong",n));m.append(c);
  });
  $("pending-panel").hidden=principal.role!=="approver";
  if(principal.role==="approver"){
    const {proposals}=await api("/api/proposals/pending"), list=$("pending");list.replaceChildren();
    if(!proposals.length)list.append(node("p","No proposals are waiting for a decision."));
    proposals.forEach(p=>{const row=node("div",undefined,"item");
      row.append(node("strong",p.action),node("p","Incident "+p.incident.slice(0,12)+" · Proposed by "+p.proposer+" · "+time(p.created)),...decisions(p),
        button("Inspect",()=>inspect(p.incident)));list.append(row)});
  }
  const q=$("queue");q.replaceChildren();
  const n=await api("/api/notifications"), alerts=$("notifications");alerts.replaceChildren();
  if(!n.notifications.length)alerts.append(node("p","No escalations recorded."));
  n.notifications.forEach(item=>{
    const row=node("div",undefined,"item");row.append(pill(item.level),node("p",time(item.created)+" · "+(item.acknowledged_by?"Acknowledged":"Awaiting acknowledgement")));
    if(principal.role==="responder" && !item.acknowledged_by)
      row.append(button("Acknowledge",async()=>{await api("/api/notifications/"+item.id+"/ack","POST",{});await refresh();msg("Acknowledged.")}));
    alerts.append(row);
  });
  if(!incidents.length)q.append(node("p","No incidents in this bank workspace."));
  incidents.forEach(i=>{const row=node("div",undefined,"item");row.append(pill(i.level),node("p",i.id.slice(0,12)+" · "+i.status+" · "+time(i.updated)),
    button("Inspect",()=>inspect(i.id)));q.append(row)});
  if(selected)await inspect(selected);
  $("audit-panel").hidden=principal.role!=="auditor";
  if(principal.role==="auditor"){
    const a=await api("/api/audit");$("audit").replaceChildren(...a.audit.map(r=>node("p",time(r.created)+" · "+r.action+" · "+who(r))));
  }
}
function decisions(p){
  return [["Approve","approve","Approval recorded."],["Reject","reject","Rejection recorded."]].map(([label,op,done])=>
    button(label,async()=>{await api("/api/proposals/"+p.id+"/"+op,"POST",{});await refresh();msg(done)},op==="approve"?"":"secondary"));
}
async function inspect(id){
  const d=await api("/api/incidents/"+id);selected=id;
  const root=$("detail");root.replaceChildren(pill(d.incident.level),node("p",id+" · "+d.incident.status));
  root.append(node("h2","Detection assessment"),node("p","Policy "+d.policy_version+" · Recent signals"));
  if(!d.assessments.length)root.append(node("p","No multi-signal rule matched in the current window."));
  d.assessments.forEach(a=>{const c=node("div",undefined,"item");c.append(node("strong",a.category.replaceAll("_"," ")+" · "+a.service),
    node("p","What happened: "+a.happened),node("p","Why flagged: "+a.why),node("p","What to do: "+a.next));root.append(c)});
  const live=d.proposals.filter(p=>!["cancelled","rejected"].includes(p.status));
  const done=[true,live.length>0,live.some(p=>p.approver),live.some(p=>p.approver&&!["pending","approved"].includes(p.status)),
    d.recovery.some(r=>r.status!=="pending"),d.incident.status!=="open"];
  const steps=node("ol",undefined,"steps");
  ["Detection","Investigation","Approval","Simulated response","Recovery","Closure"].forEach((s,i)=>steps.append(node("li",(done[i]?"✓ ":"")+s,done[i]?"done":"")));
  root.append(steps);
  if(principal.role==="auditor")root.append(button("Download report",async()=>{
    const r=await fetch("/api/incidents/"+id+"/report",{headers:{Authorization:"Bearer "+token}});
    if(!r.ok)throw Error("Report failed");
    const a=node("a");a.href=URL.createObjectURL(await r.blob());a.download="incident-"+id.slice(0,12)+".txt";a.click();URL.revokeObjectURL(a.href);
  }));
  root.append(node("h2","Threat intelligence matches"));
  if(!d.intelligence.length)root.append(node("p","No unexpired bank-scoped indicator matches."));
  d.intelligence.forEach(i=>root.append(node("p",i.indicator+" · "+i.provider+" · "+i.confidence)));
  root.append(button("View timeline",async()=>{
    const t=await api("/api/incidents/"+id+"/timeline"), panel=node("div",undefined,"item");
    panel.append(node("strong","Incident timeline"));
    const names=Object.fromEntries(d.proposals.map(p=>[p.id,p.action]));
    t.timeline.forEach(r=>panel.append(node("p",time(r.created)+" · "+r.action+(names[r.target]?" ("+names[r.target]+")":"")+" · "+who(r))));
    root.append(panel);
  }));
  root.append(node("h2","Supporting events"));
  d.evidence.forEach(e=>{const row=node("div",undefined,"item");row.append(node("strong",e.signal),node("p",e.account+" · "+e.service+" · "+e.channel+" · "+time(e.occurred)));root.append(row)});
  if(principal.role==="analyst" && d.incident.status==="open"){
    const actions=node("div",undefined,"actions"), select=node("select");
    d.allowed_actions.forEach(a=>{const o=node("option",a);o.value=a;select.append(o)});
    actions.append(select,button("Propose review",async()=>{await api("/api/incidents/"+id+"/proposals","POST",{action:select.value});await refresh();msg("Proposal recorded.")}));root.append(actions);
  }
  d.proposals.forEach(p=>{
    const row=node("div",undefined,"item");row.append(node("strong",p.action),node("p",p.status+" · Proposed by "+p.proposer+(p.approver?" · "+(p.status==="rejected"?"Rejected":"Approved")+" by "+p.approver:"")));
    if(principal.role==="approver" && p.status==="pending")row.append(...decisions(p));
    if(principal.role==="approver" && ["pending","approved"].includes(p.status))row.append(button("Cancel proposal",async()=>{await api("/api/proposals/"+p.id+"/cancel","POST",{});await refresh();msg("Proposal cancelled.")}));
    if(principal.role==="responder" && ["approved","simulated"].includes(p.status)){
      const op=p.status==="approved"?"simulate":"rollback";
      row.append(button(op==="simulate"?"Simulate response":"Simulate rollback",async()=>{await api("/api/proposals/"+p.id+"/"+op,"POST",{});await refresh();msg("Simulation recorded.")}));
    }root.append(row);
  });
  root.append(node("h2","Recovery review"));
  d.recovery.forEach(r=>{
    const row=node("div",undefined,"item");row.append(node("p",r.status+" · "+r.author),node("p",r.checks));
    if(principal.role==="approver" && r.status==="pending")
      row.append(button("Verify recovery",async()=>{await api("/api/recovery/"+r.id+"/verify","POST",{});await refresh();msg("Recovery review recorded.")}));
    root.append(row);
  });
  if(principal.role==="analyst" && d.incident.status==="open"){
    const form=node("form"), fields={};
    ["backup_check","service_validation","monitoring_check"].forEach(k=>{
      const label=node("label",k.replaceAll("_"," ")+" evidence ID"), input=node("input");
      input.required=true;input.maxLength=64;input.pattern="[A-Za-z0-9_-]{1,64}";fields[k]=input;
      label.append(input);form.append(label);
    });
    const submit=node("button","Record recovery checks","secondary");form.append(submit);
    form.onsubmit=async e=>{e.preventDefault();submit.disabled=true;try{
      await api("/api/incidents/"+id+"/recovery","POST",Object.fromEntries(Object.entries(fields).map(([k,v])=>[k,v.value])));
      await refresh();msg("Recovery evidence submitted for independent review.");
    }catch(err){msg(err.message);submit.disabled=false}};
    root.append(form);
  }
  if(principal.role==="approver" && d.incident.status==="open")root.append(button("Close incident",async()=>{await api("/api/incidents/"+id+"/close","POST",{});await refresh();msg("Incident closed.")}));
}
$("connect").onsubmit=async e=>{e.preventDefault();token=$("token").value.trim();try{
  principal=await api("/api/whoami");$("token").value="";$("bank").textContent=principal.bank;
  $("role").textContent=principal.subject+" · "+principal.role;$("access").hidden=true;$("workspace").hidden=false;msg();await refresh();
}catch(err){token="";principal=null;msg(err.message)}};
$("disconnect").onclick=()=>{token="";principal=null;selected=null;$("pending").replaceChildren();$("access").hidden=false;$("workspace").hidden=true;$("detail").replaceChildren(node("p","Select an incident to inspect evidence."));msg()};
$("refresh").onclick=()=>refresh().catch(e=>msg(e.message));

