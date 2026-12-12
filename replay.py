"""Compare two local captures and write a private-by-default HTML/JSON report."""
import argparse
import html
import json
import math
from pathlib import Path
import sys
import xml.etree.ElementTree as ET

from analyze import analyze
from capture import CaptureError

LABELS={"dns_response":"DNS response","dns_slow":"Slow DNS response","tcp_repeat":"Possible TCP retransmission"}


def svg_timeline(traces):
    duration=max((v["duration_ms"] for _,v in traces), default=0) or 1
    spacing=10**math.floor(math.log10(duration/6))
    step=next(k*spacing for k in (1,2,2.5,5,10) if k*spacing >= duration/6)
    ticks=max(1,math.ceil(duration/step))
    maximum=step*ticks
    width,height,left,right=960,350,189,908
    palette={"dns_response":"#2d6554","dns_slow":"#99412d","tcp_repeat":"#99412d"}

    def x(ms):
        return left+(right-left)*max(0,min(maximum,ms))/maximum

    def label(group,xx,yy,value,**attrs):
        el=ET.SubElement(group,"text",x=str(xx),y=str(yy),**attrs)
        el.text=str(value)
        return el

    def rule(group,x1,y1,x2,y2,stroke,**attrs):
        return ET.SubElement(group,"line",x1=str(x1),y1=str(y1),x2=str(x2),y2=str(y2),stroke=stroke,**attrs)

    root=ET.Element("svg",xmlns="http://www.w3.org/2000/svg",viewBox=f"0 0 {width} {height}",
                    role="img",width=str(width),height=str(height))
    ET.SubElement(root,"title").text="Relative capture timeline, baseline and incident"
    ET.SubElement(root,"desc").text="Two capture strips with marked DNS response durations and possible TCP retransmission times."
    ET.SubElement(root,"rect",width=str(width),height=str(height),fill="#faf8ef")
    g=ET.SubElement(root,"g",fill="#182825",**{"font-family":"DejaVu Sans, sans-serif","font-size":"13"})
    mono={"font-family":"DejaVu Sans Mono, monospace"}
    caps={**mono,"font-size":"10","letter-spacing":"1.6","font-weight":"bold","fill":"#43554e"}
    label(g,26,27,"FIG. 01  /  PACKET TIMING",**caps)
    label(g,26,58,"Baseline vs. incident",**{"font-family":"DejaVu Serif, serif","font-size":"28"})
    label(g,933,55,"TIME FROM FIRST PACKET",**{**caps,"text-anchor":"end"})
    rule(g,26,75,934,75,"#797d6e")
    for j in range(ticks+1):
        tx=x(j*step)
        rule(g,tx,97,tx,273,"#dad9cc")
        label(g,tx,289,f"{j*step:g}",**{**mono,"text-anchor":"middle","font-size":"11","fill":"#475650"})
    label(g,934,289,"ms",**{**mono,"font-size":"11","text-anchor":"end","fill":"#475650"})

    for i,(name,trace) in enumerate(traces):
        y=105+i*95
        label(g,26,y+4,f"0{i+1}  {name.upper()}",**caps)
        label(g,48,y+31,"DNS answer",fill="#43554e")
        label(g,48,y+57,"TCP repeat",fill="#43554e")
        for yy in (y+26,y+52):
            rule(g,left,yy,right,yy,"#d7d9ce",**{"stroke-dasharray":"2 4"})
            rule(g,left,yy,x(trace["duration_ms"]),yy,"#8d9b8c")
        dns_count=sum(e["kind"].startswith("dns_") for e in trace["timeline"])
        tcp_count=sum(e["kind"]=="tcp_repeat" for e in trace["timeline"])
        for e in trace["timeline"][:1200]:
            xx=x(e["start_ms"])
            kind=e["kind"]
            color=palette[kind]
            if kind=="tcp_repeat":
                yy=y+52
                marker=ET.SubElement(g,"polygon",fill="#faf8ef",stroke=color,
                                     points=f"{xx},{yy-5} {xx+5},{yy} {xx},{yy+5} {xx-5},{yy}",
                                     **{"stroke-width":"2"})
                if tcp_count==1 and dns_count<=1:
                    label(g,xx+9 if xx<right-103 else xx-9,yy-9,f"repeat @ {e['start_ms']:g} ms",
                          **{**mono,"text-anchor":"start" if xx<right-103 else "end","font-size":"10","fill":color})
            else:
                end=x(e["end_ms"])
                yy=y+26
                marker=rule(g,xx,yy,max(xx+2,end),yy,color,**{"stroke-width":"4"})
                rule(g,xx,yy-5,xx,yy+5,color)
                rule(g,end,yy-5,end,yy+5,color)
                if dns_count==1:
                    label(g,end+8 if end<right-58 else end-8,yy-8,f"{e['value_ms']:g} ms",
                          **{**mono,"text-anchor":"start" if end<right-58 else "end","font-size":"11","fill":color})
            clue=LABELS[kind]+f" at {e['start_ms']:g} ms"
            if e["value_ms"] is not None:
                clue+=f", latency {e['value_ms']:g} ms"
            ET.SubElement(marker,"title").text=clue

    rule(g,26,307,934,307,"#797d6e")
    rule(g,28,327,47,327,palette["dns_response"],**{"stroke-width":"4"})
    label(g,55,331,"DNS query → response",**mono)
    rule(g,269,327,288,327,palette["dns_slow"],**{"stroke-width":"4"})
    label(g,296,331,"Above latency threshold",**mono)
    ET.SubElement(g,"polygon",points="556,322 561,327 556,332 551,327",fill="#faf8ef",stroke=palette["tcp_repeat"],**{"stroke-width":"2"})
    label(g,570,331,"Possible repeated TCP sequence range",**mono)
    return ET.tostring(root, encoding="unicode")


def report_html(traces, timeline):
    summaries=[]
    rows=[]
    for i,(label,trace) in enumerate(traces,1):
        c=trace["counts"]
        med=trace["dns_median_ms"]
        med="Not observed" if med is None else f"{med:g} ms"
        summaries.append(f"<tr><th scope='row'><span class='index'>0{i}</span> {label}</th><td>{c.get('packets',0)}</td>"
                         f"<td>{c.get('matched_dns_responses',0)}</td><td>{med}</td>"
                         f"<td>{c.get('slow_dns_responses',0)}</td><td>{c.get('possible_tcp_retransmissions',0)}</td></tr>")
        for e in trace["timeline"][:120]:
            delay=e["value_ms"]
            delay="—" if delay is None else f"{delay:g} ms"
            rows.append(f"<tr><td>{label}</td><td>{LABELS[e['kind']]}</td><td>{e['start_ms']:g} ms</td><td>{delay}</td></tr>")
    if not rows:
        rows.append("<tr><td colspan='4'>No matching DNS or TCP signals were observed.</td></tr>")
    threshold=traces[0][1]["slow_dns_threshold_ms"]
    a,b=(trace for _,trace in traces)
    am,bm=a["dns_median_ms"],b["dns_median_ms"]
    if am is not None and bm is not None:
        delta=bm-am
        change=f"{abs(delta):g} ms {'higher' if delta>0 else 'lower'}" if delta else "unchanged"
        lead=f"Median DNS response time: {am:g} ms in the baseline and {bm:g} ms in the incident ({change})."
    else:
        lead="A direct DNS latency comparison is unavailable because at least one capture has no matched answer."
    rt=b["counts"].get("possible_tcp_retransmissions",0)
    observation=f"The incident has {rt} possible TCP retransmission{'s' if rt!=1 else ''}."
    return """<!doctype html>
<html lang="en"><head><meta charset="utf-8"><meta name="viewport" content="width=device-width, initial-scale=1">
<title>Network Incident Replay | Capture comparison</title>
<style>
*{box-sizing:border-box}body{margin:0;background:#faf8ef;color:#182825;font-family:system-ui,-apple-system,Segoe UI,sans-serif}
main{max-width:1070px;padding:35px 36px 64px;margin:auto}header{border-top:3px solid #182825;padding-top:13px;border-bottom:1px solid #aaa99a;margin-bottom:20px}
.kicker,.index,.measure,.figure-caption,.section-label{font-family:ui-monospace,Consolas,monospace;font-variant-numeric:tabular-nums}
.kicker,.section-label{letter-spacing:.11em;text-transform:uppercase;font-size:.73rem;font-weight:650;color:#40534a}
.kicker{display:flex;justify-content:space-between;gap:12px}
h1{font-family:Georgia,serif;font-size:clamp(2.4rem,5.6vw,4.2rem);font-weight:500;line-height:1.04;margin:.30em 0}
h2{font-size:1.2rem;margin:0 0 .50em}p{line-height:1.55}.dek{color:#40534a;max-width:67ch;margin:0 0 16px}
.note{border-left:3px solid #99412d;padding:2px 0 3px 14px;margin:0 0 19px;font-size:.98rem}
.note p{margin:3px 0}.note p+p{color:#40534a}
figure{margin:0 0 23px}.plot{overflow:auto;border-block:1px solid #aaa99a}
svg{display:block;width:100%;height:auto;min-width:660px}
.figure-caption{font-size:.77rem;line-height:1.55;color:#40534a;margin-top:8px}
section{margin-top:20px}.scroll{overflow:auto}
table{width:100%;border-collapse:collapse;font-size:.86rem;text-align:left;white-space:nowrap;font-variant-numeric:tabular-nums}
th,td{padding:9px 13px;border-bottom:1px solid #d5d4c8}td:first-child,th:first-child{padding-left:0}
thead th{font-weight:650;border-bottom-color:#8f9183}.index{margin-right:8px;color:#52675b}.footnote{font-size:.82rem;color:#40534a}
a{color:#2d6554;text-underline-offset:2px}
@media(max-width:680px){main{padding:21px 16px 42px}.kicker{font-size:.63rem}th,td{padding:8px}}
</style></head><body><main>
<header><div class="kicker"><span>Network Incident Replay</span><span>Offline capture report</span></div>
<h1>Packet timing notes</h1><p class="dek">A baseline and an incident capture, aligned to the first observed packet in each file.</p></header>
<div class="note"><div class="section-label">What changed</div><p>"""+html.escape(lead)+"""</p><p>"""+html.escape(observation)+"""</p></div>
<figure><div class="plot">"""+timeline+f"""</div><figcaption class="figure-caption">Slow DNS threshold: {threshold:g} ms. Timing marks use elapsed time in each capture. See <a href="summary.json">summary.json</a> for full counts and retained events.</figcaption></figure>
<section><h2>Capture summary</h2><div class="scroll"><table><thead><tr><th scope="col">Capture</th><th scope="col">Packets</th><th scope="col">DNS matches</th><th scope="col">Median DNS</th><th scope="col">Slow answers</th><th scope="col">Possible TCP repeats</th></tr></thead><tbody>"""+''.join(summaries)+"""</tbody></table></div></section>
<section><h2>Observed events</h2><div class="scroll"><table><thead><tr><th scope="col">Capture</th><th scope="col">Signal</th><th scope="col">Time</th><th scope="col">DNS latency</th></tr></thead><tbody>"""+''.join(rows)+"""</tbody></table></div>
<p class="footnote">The plot shows up to 1,200 signals per capture; this table shows up to 120 per capture. Repeated sequence ranges can suggest retransmission but do not establish packet loss. Confirm in the original capture before assigning a root cause. Exported reports contain no addresses, domain names, ports, capture names, or payloads.</p></section></main></body></html>"""


def run(first, second, out, slow_dns):
    if not math.isfinite(slow_dns) or slow_dns <= 0:
        raise ValueError("The slow-DNS threshold must be a positive finite number.")
    for path in (first,second):
        if not path.is_file():
            raise ValueError("Inputs must be local capture files.")
    traces=[("Baseline",analyze(first,slow_dns)),("Incident",analyze(second,slow_dns))]
    timeline=svg_timeline(traces)
    out.mkdir(parents=True,exist_ok=True)
    (out/"timeline.svg").write_text(timeline,encoding="utf-8")
    (out/"report.html").write_text(report_html(traces,timeline),encoding="utf-8")
    (out/"summary.json").write_text(json.dumps({name.lower():trace for name,trace in traces},indent=2)+"\n",encoding="utf-8")
    return traces


def main():
    parser=argparse.ArgumentParser(description=__doc__)
    parser.add_argument("baseline",type=Path)
    parser.add_argument("incident",type=Path)
    parser.add_argument("--out",type=Path,default=Path("report"),help="report output directory")
    parser.add_argument("--slow-dns-ms",type=float,default=100.0)
    args=parser.parse_args()
    try:
        traces=run(args.baseline,args.incident,args.out,args.slow_dns_ms)
    except (OSError,CaptureError,ValueError) as err:
        print(f"Error: {err}",file=sys.stderr)
        return 2
    for label,v in traces:
        c=v["counts"]
        print(f"{label}: DNS median {v['dns_median_ms']} ms; "
              f"{c.get('possible_tcp_retransmissions',0)} possible TCP retransmission(s).")
    print(f"Report: {args.out/'report.html'}")
    return 0


if __name__=="__main__":
    sys.exit(main())
