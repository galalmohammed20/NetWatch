"use strict";
const $ = id => document.getElementById(id);
const token = document.querySelector('meta[name="netwatch-token"]').content;
let current = null, active = "overview", busy = false;
const labels = {
  overview:["Capture overview","Inspect packet metadata and prioritize what deserves a closer look."],
  traffic:["Network traffic","Explore source hosts, destinations and directional flows."],
  findings:["Security indicators","Review threshold-based signals and their supporting counts."],
  exports:["Export & methodology","Download portable reports and understand the scope of analysis."]
};
const human = v => String(v).replaceAll("_"," ").replace(/^(.)/, c=>c.toUpperCase());
const el = (tag, text, cls) => {
  const node = document.createElement(tag);
  if(text !== undefined) node.textContent = String(text);
  if(cls) node.className = cls;
  return node;
};
const fmt = n => Number(n).toLocaleString("en-US");
function put(id, ...nodes){ $(id).replaceChildren(...nodes); }
function table(headers, rows){
  if(!rows.length) return el("p","No matching entries.");
  const wrapper=el("div",undefined,"table-wrap"), t=el("table"), head=el("thead"), hr=el("tr"), body=el("tbody");
  headers.forEach(h=>hr.append(el("th",h))); head.append(hr); t.append(head);
  rows.forEach(row=>{const tr=el("tr"); row.forEach(val=>tr.append(el("td",val??"—"))); body.append(tr);});
  t.append(body); wrapper.append(t); return wrapper;
}
function select(view){
  active=view;
  $("view-title").textContent=labels[view][0];
  $("view-subtitle").textContent=labels[view][1];
  $("crumb").textContent=view.toUpperCase();
  document.querySelectorAll(".nav").forEach(n=>{
    const selected=n.dataset.view===view;
    n.classList.toggle("active",selected);
    if(selected)n.setAttribute("aria-current","page");else n.removeAttribute("aria-current");
  });
  Object.keys(labels).forEach(v=>$(v).hidden=v!==active);
}
function findings(list){
  if(!list.length)return [el("p","No matching indicators. Absence of indicators does not establish safety.")];
  return list.map(i=>{
    const card=el("article",undefined,"finding"), title=el("div",undefined,"finding-title");
    title.append(el("h3",human(i.type)),el("span",fmt(i.count)+" observed","count"));
    card.append(title,el("p",i.destination?i.source+" → "+i.destination:i.source,"address"),el("p",i.detail));
    return card;
  });
}
function filterFlows(){
  if(!current)return;
  const query=$("flow-search").value.trim().toLowerCase();
  const rows=current.report.top_directional_flows.map(f=>[f.source,f.source_port,f.destination,f.destination_port,f.protocol,f.count])
    .filter(row=>row.join(" ").toLowerCase().includes(query));
  put("flows",table(["Source","Src port","Destination","Dst port","Protocol","Packets"],rows));
}
function filterFindings(){
  if(!current)return;
  const q=$("finding-search").value.trim().toLowerCase();
  put("finding-list",...findings(current.report.indicators.filter(i=>
    [human(i.type),i.source,i.destination,i.detail].join(" ").toLowerCase().includes(q))));
}
function display(result){
  current=result;
  const r=result.report;
  $("filename").textContent="CAPTURE: "+r.capture;
  $("scope").textContent="Classic Ethernet PCAP · Schema "+r.schema_version;
  $("nav-count").textContent=r.indicators.length;
  const metrics=[["Packets",r.packet_count],["Wire bytes",r.wire_bytes],["Duration (s)",r.duration_seconds],["Indicators",r.indicators.length]];
  put("metrics",...metrics.map(([label,value])=>{
    const card=el("div",undefined,"metric"); card.append(el("span",label),el("strong",fmt(value)));return card;
  }));
  $("warning").textContent="Review signals, not proof of compromise. "+r.truncated_or_malformed_packets+" truncated or malformed packet(s) observed.";
  const protocols=Object.entries(r.protocols);
  put("protocol-chart",...(protocols.length?protocols.map(([name,count])=>{
    const row=el("div",undefined,"chart-row");
    const meter=el("meter");meter.min=0;meter.max=Math.max(1,r.packet_count);meter.value=count;meter.setAttribute("aria-label",name+": "+count+" packets");
    row.append(el("span",name),meter,el("strong",fmt(count)));return row;
  }):[el("p","No packets.")]));
  put("summary",table(["Metric","Count"],[...Object.entries(r.tcp),...Object.entries(r.dns_udp)].map(([k,v])=>[human(k),fmt(v)])));
  put("preview",...findings(r.indicators.slice(0,3)));
  put("sources",table(["Host","Packets"],r.top_sources.map(x=>[x.address,x.count])));
  put("destinations",table(["Host","Packets"],r.top_destinations.map(x=>[x.address,x.count])));
  put("threshold-summary",table(["Metric","Threshold"],Object.entries(r.thresholds).map(([k,v])=>[human(k),v])));
  put("limitations",...r.limitations.map(x=>el("li",x)));
  $("flow-search").value="";$("finding-search").value="";
  filterFlows();filterFindings();$("empty").hidden=true;$("results").hidden=false;select("overview");
}
function message(text,error=false){$("status").textContent=text;$("status").classList.toggle("error",error);}
async function run(demo){
  if(busy)return;
  const file=$("capture-file").files[0];
  if(!demo&&!file){message("Choose a PCAP file first.",true);return;}
  if(!demo&&(file.size<24||file.size>64*1024*1024)){message("Choose a file between 24 bytes and 64 MiB.",true);return;}
  const fields=["syn","ports","dns"];
  if(fields.some(k=>!$(k).checkValidity())){message("Thresholds must be integers from 1 to 200,000.",true);return;}
  const q=new URLSearchParams(fields.map(k=>[k,$(k).value]));
  busy=true;["demo","empty-demo","analyze"].forEach(id=>$(id).disabled=true);
  message("Analyzing capture locally…");
  try{
    const headers={"X-NetWatch-Token":token};
    if(!demo){headers["Content-Type"]="application/octet-stream";headers["X-Capture-Name"]=encodeURIComponent(file.name);}
    const response=await fetch((demo?"/api/demo":"/api/analyze")+"?"+q,{method:"POST",headers,body:demo?null:file,credentials:"same-origin"});
    const result=await response.json();
    if(!response.ok)throw Error(result.error||"Analysis failed.");
    display(result);
    message("Analysis complete: "+result.report.packet_count+" packets, "+result.report.indicators.length+" indicators.");
  }catch(error){message("Analysis failed: "+error.message+(current?" Previous report is still displayed.":""),true);}
  finally{busy=false;["demo","empty-demo","analyze"].forEach(id=>$(id).disabled=false);}
}
function download(content,mime,name){
  const url=URL.createObjectURL(new Blob([content],{type:mime}));
  const link=el("a");link.href=url;link.download=name;document.body.append(link);link.click();link.remove();
  setTimeout(()=>URL.revokeObjectURL(url),1000);
}
document.querySelectorAll(".nav").forEach(b=>b.addEventListener("click",()=>select(b.dataset.view)));
document.querySelectorAll("[data-jump]").forEach(b=>b.addEventListener("click",()=>select(b.dataset.jump)));
$("capture-form").addEventListener("submit",e=>{e.preventDefault();run(false);});
$("demo").addEventListener("click",()=>run(true));$("empty-demo").addEventListener("click",()=>run(true));
$("flow-search").addEventListener("input",filterFlows);$("finding-search").addEventListener("input",filterFindings);
$("export-html").addEventListener("click",()=>{if(current)download(current.html,"text/html;charset=utf-8","netwatch-report.html");});
$("export-json").addEventListener("click",()=>{if(current)download(JSON.stringify(current.report,null,2)+"\n","application/json","netwatch-report.json");});
