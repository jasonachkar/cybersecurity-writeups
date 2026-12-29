import{t as e}from"./chunk-JWPE2WC7.A3RzWITa.js";import{f as t}from"./diagrams.CbFrz2jJ.js";import{i,p}from"./chunk-75Z2AOVW.4q6qCNej.js";import{H,K as s,U,a,c,f,v,w,x,y}from"./chunk-DU6HZSFF.Djqm04rD.js";import{n}from"./d3-selection.Cv9LtvJc.js";import{n as h}from"./chunk-Y2CYZVJY.DsF7k-Jl.js";import{n as g}from"./mermaid-parser.core.DCvmJz7n.js";import{n as _,x as u}from"./dist.BFJN6zRn.js";import{r}from"./d3-scale.CmDW3Bll.js";var b=f.pie,l={sections:new Map,showData:!1,config:b},S=l.sections,C=l.showData,d=structuredClone(b),T={getConfig:h(()=>structuredClone(d),`getConfig`),clear:h(()=>{S=new Map,C=l.showData,a()},`clear`),setDiagramTitle:s,getDiagramTitle:w,setAccTitle:U,getAccTitle:y,setAccDescription:H,getAccDescription:v,addSection:h(({label:e,value:t})=>{if(t<0)throw Error(`"${e}" has invalid value: ${t}. Negative values are not allowed in pie charts. All slice values must be >= 0.`);S.has(e)||(S.set(e,t),n.debug(`added new section: ${e}, with value: ${t}`))},`addSection`),getSections:h(()=>S,`getSections`),setShowData:h(e=>{C=e},`setShowData`),getShowData:h(()=>C,`getShowData`)},E=h((t,i)=>{e(t,i),i.setShowData(t.showData),t.sections.map(i.addSection)},`populateDb`),D={parse:h(async e=>{let t=await g(`pie`,e);n.debug(t),E(t,T)},`parse`)},O=h(e=>`
  .pieCircle{
    stroke: ${e.pieStrokeColor};
    stroke-width : ${e.pieStrokeWidth};
    opacity : ${e.pieOpacity};
  }
  .pieCircle.highlighted{
    scale: 1.05;
    opacity: 1;
  }
  .pieCircle.highlightedOnHover:hover{
    transition-duration: 250ms;
    scale: 1.05;
    opacity: 1;
  }
  .pieOuterCircle{
    stroke: ${e.pieOuterStrokeColor};
    stroke-width: ${e.pieOuterStrokeWidth};
    fill: none;
  }
  .pieTitleText {
    text-anchor: middle;
    font-size: ${e.pieTitleTextSize};
    fill: ${e.pieTitleTextColor};
    font-family: ${e.fontFamily};
  }
  .slice {
    font-family: ${e.fontFamily};
    fill: ${e.pieSectionTextColor};
    font-size:${e.pieSectionTextSize};
    // fill: white;
  }
  .legend text {
    fill: ${e.pieLegendTextColor};
    font-family: ${e.fontFamily};
    font-size: ${e.pieLegendTextSize};
  }
`,`getStyles`),k=h(e=>{let t=[...e.values()].reduce((e,t)=>e+t,0),i=[...e.entries()].map(([e,t])=>({label:e,value:t})).filter(e=>e.value/t*100>=1);return u().value(e=>e.value).sort(null)(i)},`createPieArcs`),A={parser:D,db:T,renderer:{draw:h((e,H,s,U)=>{n.debug(`rendering pie chart
`+e);let a=U.db,f=x(),v=i(a.getConfig(),f.pie),w=t(H),y=w.append(`g`);y.attr(`transform`,`translate(225,225)`);let{themeVariables:h}=f,[g]=p(h.pieOuterStrokeWidth);g??=2;let u=v.legendPosition,b=v.textPosition,l=v.donutHole>0&&v.donutHole<=.9?v.donutHole:0,S=_().innerRadius(l*185).outerRadius(185),C=_().innerRadius(185*b).outerRadius(185*b),d=y.append(`g`);d.append(`circle`).attr(`cx`,0).attr(`cy`,0).attr(`r`,185+g/2).attr(`class`,`pieOuterCircle`);let T=a.getSections(),E=k(T),D=[h.pie1,h.pie2,h.pie3,h.pie4,h.pie5,h.pie6,h.pie7,h.pie8,h.pie9,h.pie10,h.pie11,h.pie12],O=0;T.forEach(e=>{O+=e});let A=E.filter(e=>(e.data.value/O*100).toFixed(0)!==`0`),j=r(D).domain([...T.keys()]);d.selectAll(`mySlices`).data(A).enter().append(`path`).attr(`d`,S).attr(`fill`,e=>j(e.data.label)).attr(`class`,e=>{let t=`pieCircle`;return v.highlightSlice===`hover`?t+=` highlightedOnHover`:v.highlightSlice===e.data.label&&(t+=` highlighted`),t}),d.selectAll(`mySlices`).data(A).enter().append(`text`).text(e=>(e.data.value/O*100).toFixed(0)+`%`).attr(`transform`,e=>`translate(`+C.centroid(e)+`)`).style(`text-anchor`,`middle`).attr(`class`,`slice`);let M=y.append(`text`).text(a.getDiagramTitle()).attr(`x`,0).attr(`y`,-200).attr(`class`,`pieTitleText`),N=[...T.entries()].map(([e,t])=>({label:e,value:t})),P=y.selectAll(`.legend`).data(N).enter().append(`g`).attr(`class`,`legend`);P.append(`rect`).attr(`width`,18).attr(`height`,18).style(`fill`,e=>j(e.label)).style(`stroke`,e=>j(e.label)),P.append(`text`).attr(`x`,22).attr(`y`,14).text(e=>a.getShowData()?`${e.label} [${e.value}]`:e.label);let F=Math.max(...P.selectAll(`text`).nodes().map(e=>e?.getBoundingClientRect().width??0)),I=450,L=490,R=N.length*22;switch(u){case`center`:P.attr(`transform`,(e,t)=>{let i=22*N.length/2,p=-F/2-22,H=t*22-i;return`translate(`+p+`,`+H+`)`});break;case`top`:I+=R,P.attr(`transform`,(e,t)=>`translate(${-F/2-22}, ${t*22-185})`),d.attr(`transform`,()=>`translate(0, ${R+22})`);break;case`bottom`:I+=R,P.attr(`transform`,(e,t)=>{let i=-F/2-22,p=t*22- -207;return`translate(`+i+`,`+p+`)`});break;case`left`:L+=22+F,P.attr(`transform`,(e,t)=>{let i=22*N.length/2;return`translate(-207,`+(t*22-i)+`)`}),d.attr(`transform`,()=>`translate(${F+18+4}, 0)`);break;default:L+=22+F,P.attr(`transform`,(e,t)=>{let i=22*N.length/2;return`translate(216,`+(t*22-i)+`)`})}let z=M.node()?.getBoundingClientRect().width??0,B=225-z/2,V=225+z/2,m=Math.min(0,B),o=Math.max(L,V)-m;w.attr(`viewBox`,`${m} 0 ${o} ${I}`),c(w,I,o,v.useMaxWidth)},`draw`)},styles:O};export{A as diagram};