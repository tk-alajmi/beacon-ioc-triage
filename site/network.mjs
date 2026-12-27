import {parse} from './core.mjs'

// Local CSS classes only. No provider-controlled image URL, HTML or CSS.
const countries=new Set('ad ae af ag ai al am ao aq ar as at au aw ax az ba bb bd be bf bg bh bi bj bl bm bn bo bq br bs bt bv bw by bz ca cc cd cf cg ch ci ck cl cm cn co cr cu cv cw cx cy cz de dj dk dm do dz ec ee eg eh er es et fi fj fk fm fo fr ga gb gd ge gf gg gh gi gl gm gn gp gq gr gs gt gu gw gy hk hm hn hr ht hu id ie il im in io iq ir is it je jm jo jp ke kg kh ki km kn kp kr kw ky kz la lb lc li lk lr ls lt lu lv ly ma mc md me mf mg mh mk ml mm mn mo mp mq mr ms mt mu mv mw mx my mz na nc ne nf ng ni nl no np nr nu nz om pa pe pf pg ph pk pl pm pn pr ps pt pw py qa re ro rs ru rw sa sb sc sd se sg sh si sj sk sl sm sn so sr ss st sv sx sy sz tc td tf tg th tj tk tl tm tn to tr tt tv tw tz ua ug um us uy uz va vc ve vg vi vn vu wf ws ye yt za zm zw'.toUpperCase().split(' '))
export function countryCode(value) {
  return typeof value==='string' && /^[a-z]{2}$/i.test(value) && countries.has(value.toUpperCase()) ? value.toUpperCase() : null
}

// Additional IPv6 guard: accept only known IANA allocations inside global unicast.
// Recheck alongside the special-purpose exclusions in core.mjs on registry changes.
export function lookupEligible(ip) {
  const p=parse(ip,false)
  if(p?.type!=='IP'||p.blocked||ip!==p.value) return false
  if(!ip.includes(':')) return true
  const [a,b]=ip.split(':').map(s=>parseInt(s||'0',16))
  if(a===0x2001) return b<0x1000 || (b>=0x1200 && b<0x4e00) ||
    (b>=0x5000 && b<0x6000) || (b>=0x8000 && b<0xc000)
  return (a===0x2003 && b<0x4000) || (a>=0x2400 && a<=0x241f) ||
    (a>=0x2600 && a<=0x260f) || a===0x2610 || a===0x2611 ||
    a===0x2620 || a===0x2621 || (a>=0x2630 && a<=0x263f) ||
    (a>=0x2800 && a<=0x280f) || (a>=0x2a00 && a<=0x2a1f) || (a>=0x2c00 && a<=0x2c0f)
}
