// Dependency-free DOM-contract smoke test. Not a browser/layout test.
const assert=require("node:assert/strict"), fs=require("node:fs"), vm=require("node:vm"), path=require("node:path");
const root=path.resolve(__dirname,"..");
const html=fs.readFileSync(path.join(root,"netwatch/web_assets/index.html"),"utf8");
const demo=JSON.parse(fs.readFileSync(path.join(root,"examples/demo-report/report.json"),"utf8"));
class Element {
  constructor(tag){this.tag=tag;this.children=[];this.handlers={};this.dataset={};this.hidden=false;this.files=[];this.value="";this.attrs={};this.classList={toggle(){}};}
  set textContent(value){this.text=String(value);}
  get textContent(){return (this.text||"")+this.children.map(c=>c.textContent).join("");}
  append(...nodes){this.children.push(...nodes);}
  replaceChildren(...nodes){this.children=nodes;this.text="";}
  setAttribute(k,v){this.attrs[k]=v;}
  removeAttribute(k){delete this.attrs[k];}
  addEventListener(k,fn){this.handlers[k]=fn;}
  checkValidity(){return true;}
  click(){this.clicked=true;}
  remove(){}
}
const ids=new Map([...html.matchAll(/id="([^"]+)"/g)].map(m=>[m[1],new Element("id")]));
const nav=["overview","traffic","findings","exports"].map(view=>Object.assign(new Element("button"),{dataset:{view}}));
for(const [id,val] of [["syn","10"],["ports","8"],["dns","5"]])ids.get(id).value=val;
let req, fail=false, downloads=[];
const ctx={
 document:{getElementById:id=>ids.get(id),querySelector:()=>({content:"test-token"}),createElement:tag=>new Element(tag),querySelectorAll:s=>s===".nav"?nav:[],body:new Element("body")},
 URLSearchParams, Blob, URL:{createObjectURL(blob){downloads.push(blob);return "blob:test"},revokeObjectURL(){}},setTimeout:fn=>fn(),
 fetch:async(url,options)=>{req={url,options};return fail?{ok:false,json:async()=>({error:"bad file"})}:{ok:true,json:async()=>({report:demo,html:"<html>report</html>"})};}
};
vm.createContext(ctx);
vm.runInContext(fs.readFileSync(path.join(root,"netwatch/web_assets/app.js"),"utf8"),ctx);
(async()=>{
 await vm.runInContext("run(true)",ctx);
 assert.equal(req.url,"/api/demo?syn=10&ports=8&dns=5");
 assert.equal(req.options.headers["X-NetWatch-Token"],"test-token");
 assert.equal(ids.get("nav-count").textContent,"3");
 assert.match(ids.get("metrics").textContent,/26/);
 assert.equal(ids.get("results").hidden,false);
 nav[1].handlers.click();assert.equal(ids.get("traffic").hidden,false);
 ids.get("flow-search").value="not a host";ids.get("flow-search").handlers.input();assert.match(ids.get("flows").textContent,/No matching/);
 ids.get("finding-search").value="nxdomain";ids.get("finding-search").handlers.input();assert.equal(ids.get("finding-list").children.length,1);
 ids.get("export-json").handlers.click();ids.get("export-html").handlers.click();
 assert.equal(JSON.parse(await downloads[0].text()).packet_count,26);
 assert.equal(await downloads[1].text(),"<html>report</html>");
 ids.get("capture-file").files=[{name:"test.pcap",size:400}];await vm.runInContext("run(false)",ctx);
 assert.equal(req.options.headers["X-Capture-Name"],"test.pcap");
 fail=true;await vm.runInContext("run(false)",ctx);
 assert.match(ids.get("status").textContent,/Previous report is still displayed/);
 console.log("DOM contract smoke test passed: demo, navigation, filters, exports, upload and error retention");
})().catch(err=>{console.error(err);process.exitCode=1;});
