import { useId } from 'react';

// Use timestamps as the x-axis. Missing readings and monitoring gaps split the trace.
export default function Trace({samples,read,ceiling,focus,low=0,gap=180,overlay=false}) {
  const id=useId();
  const points=samples.map(read);
  const max=ceiling??Math.max(1,...points.filter(Number.isFinite))*1.1;
  const duration=samples.at(-1)?.stamp-samples[0]?.stamp;
  const segments=[];
  let run=[];
  for(let i=0;i<points.length;i++){
    if(!Number.isFinite(points[i]) || (i && samples[i].stamp-samples[i-1].stamp>gap)) run=[];
    if(!Number.isFinite(points[i])) continue;
    if(!run.length) segments.push(run);
    const x=duration?(samples[i].stamp-samples[0].stamp)*600/duration:300;
    const y=65-60*Math.min(1,Math.max(0,(points[i]-low)/(max-low)));
    run.push([+x.toFixed(2),+y.toFixed(2)]);
  }
  return <svg className="nh-trace" viewBox="0 0 600 72" preserveAspectRatio="none" aria-hidden="true">
    <defs><linearGradient id={id} x1="0" y1="0" x2="0" y2="1">
      <stop stopColor="currentColor" stopOpacity=".22"/><stop offset="1" stopColor="currentColor" stopOpacity=".015"/>
    </linearGradient></defs>
    {!overlay && <path className="nh-rule" d="M0 5H600 M0 35H600 M0 65H600"/>}
    {segments.map((s,i)=>{
      const path='M'+s.join('L');
      return <g key={i}>
        {!overlay && s.length>1 && <path d={path+'L'+s.at(-1)[0]+' 70H'+s[0][0]+'Z'} fill={'url(#'+id+')'}/>}
        <path d={s.length===1?path+'h0.1':path} fill="none" stroke="currentColor"
          strokeWidth={s.length===1?5:2} vectorEffect="non-scaling-stroke" strokeLinejoin="round" strokeLinecap="round"/>
      </g>;
    })}
    {focus!=null && <path stroke="var(--z-text)" strokeWidth="1.5" vectorEffect="non-scaling-stroke" d={'M'+(focus*600)+' 0V72'}/>}
  </svg>;
}
