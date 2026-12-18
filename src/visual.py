"""Generate an executive preview from actual synthetic pipeline outputs."""
from collections import Counter
import matplotlib
matplotlib.use("Agg")
import matplotlib.pyplot as plt
from src.model import ROOT,load_data,detect,configuration_findings,summary


def main():
    d=load_data()
    alerts=detect(d)
    risks=configuration_findings(d["assets"])
    m=summary(d,alerts,risks)
    bg="#101B2B";panel="#17283B";ink="#E7EDF5";muted="#A9BBCD";teal="#34B5C4";amber="#F3A64C";red="#F07474"
    plt.rcParams.update({"font.family":"DejaVu Sans","font.size":11,"text.color":ink,"axes.labelcolor":muted,
                         "xtick.color":muted,"ytick.color":muted,"axes.edgecolor":"#42566A","axes.spines.top":False,"axes.spines.right":False})
    fig=plt.figure(figsize=(13.6,7.6),facecolor=bg)
    fig.text(.055,.925,"Secure DataOps Command Center",fontsize=27,weight="bold")
    fig.text(.055,.875,"Laboratório defensivo • Hackers do Bem • 64 horas",fontsize=13,color=muted)
    for x,v,l in [(0.055,m["assets"],"ativos fictícios"),(.30,m["events"],"eventos observados"),(.55,m["alerts"],"alertas detectados"),(.78,m["configuration_findings"],"achados de configuração")]:
        fig.text(x,.79,str(v),fontsize=31,weight="bold",color=teal if x<.5 else amber)
        fig.text(x,.745,l,fontsize=11,color=muted)
    ax=fig.add_axes([.07,.43,.40,.235],facecolor=panel)
    perday=Counter(e["timestamp"][:10] for e in d["events"])
    days=sorted(perday)
    xs=range(len(days))
    ax.plot(xs,[perday[x] for x in days],color=teal,linewidth=2.5,marker="o",ms=4)
    ax.set_xticks(list(xs)[::2],[d[-2:]+"/04" for d in days][::2])
    ax.set_ylim(40,60);ax.set_ylabel("Eventos")
    ax.set_title("Volume diário sintético",loc="left",weight="bold",color=ink)
    ax.grid(alpha=.13)
    ax2=fig.add_axes([.64,.43,.30,.235],facecolor=panel)
    labels={"AUTH_BURST":"Falhas de autenticação","ENDPOINT_WARNING":"Alerta de endpoint","INTEGRITY_FAILURE":"Falha de integridade",
            "PRIVILEGE_CHANGE":"Mudança de privilégio","RESTRICTED_EXPORT":"Exportação restrita","SOCIAL_REPORT":"Engenharia social"}
    order=sorted(m["alerts_by_rule"].items(),key=lambda v:(v[1],v[0]))
    ax2.barh([labels[x[0]] for x in order],[x[1] for x in order],color=teal,height=.58)
    for i,(_,v) in enumerate(order):ax2.text(v+.06,i,str(v),color=ink,va="center",weight="bold")
    ax2.set_xlim(0,2.6);ax2.set_xticks([0,1,2]);ax2.set_title("Alertas por regra",loc="left",weight="bold",color=ink);ax2.grid(axis="x",alpha=.13)
    ax3=fig.add_axes([.07,.13,.40,.19],facecolor=panel)
    kinds=["HIGH","MEDIUM"];vs=[m["alert_severity"].get(k,0) for k in kinds]
    ax3.barh(["Média","Alta"],vs[::-1],color=[amber,red],height=.54)
    for i,val in enumerate(vs[::-1]):ax3.text(val+.08,i,str(val),va="center",weight="bold")
    ax3.set_xlim(0,5);ax3.set_title("Severidade de alertas",loc="left",weight="bold",color=ink);ax3.set_xlabel("Alertas (não incidentes confirmados)");ax3.grid(axis="x",alpha=.13)
    ax4=fig.add_axes([.64,.13,.30,.19],facecolor=panel)
    kinds=["CRITICAL","HIGH"];vs=[m["risk_severity"].get(k,0) for k in kinds]
    ax4.barh(["Alto","Crítico"],vs[::-1],color=[amber,red],height=.54)
    for i,val in enumerate(vs[::-1]):ax4.text(val+.08,i,str(val),va="center",weight="bold")
    ax4.set_xlim(0,7);ax4.set_title("Criticidade dos riscos",loc="left",weight="bold",color=ink);ax4.set_xlabel("Achados simulados (score P × I)");ax4.grid(axis="x",alpha=.13)
    fig.text(.055,.035,"Dados inteiramente fictícios · Triagem DRY RUN · Nenhum ataque, varredura ou ação remota",color=muted,fontsize=10)
    fig.savefig(ROOT/"docs/assets/visao-executiva.png",dpi=150,facecolor=bg)
    plt.close(fig)
    print("PASS: preview generated using validated synthetic event and risk counts.")


if __name__=="__main__":
    main()
