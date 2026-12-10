"""Offline heuristic email risk assessment for synthetic training data."""
import argparse
import csv
import re
from collections import Counter
from email import policy
from email.parser import BytesParser
from email.utils import parseaddr
from pathlib import Path
from urllib.parse import urlsplit

URGENCY_WEIGHT = 1

def domain(address):
    return parseaddr(address)[1].rpartition('@')[2].lower()

def assess(row):
    findings = []
    def flag(condition, points, reason):
        if condition:
            findings.append((points, reason))
    sender = domain(row.get('From', ''))
    reply = domain(row.get('ReplyTo', ''))
    ret = domain(row.get('ReturnPath', ''))
    for name in ('SPF', 'DKIM'):
        value = row.get(name, '').lower()
        flag(value in ('fail', 'softfail', 'permerror'), 2, name + ' failure')
        flag(value in ('', 'none', 'unknown', 'temperror'), 1, name + ' unavailable')
    flag(bool(sender and reply and sender != reply), 2, 'Reply-To domain mismatch')
    flag(bool(sender and ret and sender != ret), 1, 'Return-Path domain mismatch')
    text = row.get('Subject', '') + ' ' + row.get('Body', '')
    flag(bool(re.search(r'\b(urgent|immediately|verify|suspended|password|act now)\b', text, re.I)), URGENCY_WEIGHT, 'Urgent or sensitive wording')
    for host in set(row.get('BodyLinkDomain', '').lower().split()):
        flag(host.endswith('.invalid') or bool(sender and host != sender and not host.endswith('.' + sender)), 3, 'Unexpected link domain: ' + host)
    flag(row.get('HasAttachment', '').lower() == 'yes', 1, 'Attachment present; review separately')
    score = sum(points for points, _ in findings)
    label = 'Critical' if score >= 10 else 'High' if score >= 7 else 'Medium' if score >= 4 else 'Low'
    return score, label, [reason for _, reason in findings]

def read_eml(path):
    msg = BytesParser(policy=policy.default).parsebytes(path.read_bytes())
    auth = ' '.join(str(x) for x in msg.get_all('Authentication-Results', []))
    def result(name):
        match = re.search(r'\b' + name + r'\s*=\s*([\w-]+)', auth, re.I)
        return match.group(1) if match else 'unknown'
    body = ' '.join(str(p.get_content()) for p in msg.walk() if p.get_content_type() in ('text/plain', 'text/html') and p.get_content_disposition() != 'attachment')
    hosts = []
    for url in re.findall(r'https?://[^\s<>"\']+', body):
        try:
            host = urlsplit(url).hostname
            if host:
                hosts.append(host)
        except ValueError:
            continue
    return {'MessageID': str(msg.get('Message-ID', path.name)), 'From': str(msg.get('From', '')), 'ReplyTo': str(msg.get('Reply-To', '')), 'ReturnPath': str(msg.get('Return-Path', '')), 'Received': ' | '.join(str(x) for x in msg.get_all('Received', [])), 'Subject': str(msg.get('Subject', '')), 'SPF': result('spf'), 'DKIM': result('dkim'), 'Body': body, 'BodyLinkDomain': ' '.join(hosts), 'HasAttachment': 'Yes' if any(msg.iter_attachments()) else 'No'}

def report(rows, results, output, source):
    from reportlab.lib import colors
    from reportlab.lib.styles import getSampleStyleSheet
    from reportlab.platypus import SimpleDocTemplate, Paragraph, Spacer, Table, TableStyle
    from reportlab.lib.pagesizes import A4
    from xml.sax.saxutils import escape
    styles = getSampleStyleSheet()
    story = [Paragraph('Email Security Audit', styles['Title']), Paragraph('Offline phishing risk assessment | ' + escape(source), styles['Normal']), Spacer(1, 14)]
    counts = Counter(x[1] for x in results)
    def table(data, widths):
        t = Table(data, colWidths=widths, repeatRows=1)
        t.setStyle(TableStyle([('BACKGROUND',(0,0),(-1,0),colors.HexColor('#18344a')),('TEXTCOLOR',(0,0),(-1,0),colors.white),('VALIGN',(0,0),(-1,-1),'TOP'),('ROWBACKGROUNDS',(0,1),(-1,-1),[colors.white,colors.HexColor('#edf2f5')]),('BOTTOMPADDING',(0,0),(-1,-1),7),('TOPPADDING',(0,0),(-1,-1),7)]))
        return t
    story += [Paragraph('Summary', styles['Heading2']), Paragraph(f'{len(rows)} messages assessed. Scores are heuristic, not calibrated probabilities.', styles['Normal']), Spacer(1,8), table([['Risk','Messages']]+[[k,str(counts[k])] for k in ('Low','Medium','High','Critical')],[240,100]), Paragraph('Method and limitations',styles['Heading2']), Paragraph('Authentication failures, domain mismatches, urgency, unexpected link domains and attachment presence contribute to the score. No links are opened. SPF/DKIM values are supplied metadata or unverified header claims; no live authentication is performed. Received headers are extracted from raw messages but not trusted or scored. CSV samples contain no full bodies or display names; those indicators cannot be verified from the dataset.',styles['Normal'])]
    labeled = [(r,x) for r,x in zip(rows,results) if r.get('ExpectedLabel')]
    if labeled:
        matches = sum(r['ExpectedLabel']==x[1] for r,x in labeled)
        story += [Paragraph('Reference label comparison',styles['Heading2']),Paragraph(f'{matches}/{len(labeled)} exact matches ({matches/len(labeled):.1%}). Reference labels are not used in scoring; disagreement is possible.',styles['Normal'])]
    story += [Paragraph('Recommendations',styles['Heading2']),Paragraph('Verify requests through a known channel, avoid opening unexpected links or attachments, and report suspicious messages for further review.',styles['Normal']),Paragraph('Message findings',styles['Heading2'])]
    data=[['Message','Score','Risk','Indicators']]
    for r,(score,label,reasons) in zip(rows,results):
        data.append([Paragraph(escape(r.get('MessageID','')),styles['Normal']),str(score),label,Paragraph(escape('; '.join(reasons) or 'None detected'),styles['Normal'])])
    story.append(table(data,[100,45,62,270]))
    def footer(c,d):
        c.setFont('Helvetica',9); c.setFillColor(colors.HexColor('#526475')); c.drawString(58,30,'Email Risk Analyzer | Offline audit'); c.drawRightString(537,30,str(d.page))
    SimpleDocTemplate(str(output),pagesize=A4,rightMargin=58,leftMargin=58,topMargin=45,bottomMargin=48).build(story,onFirstPage=footer,onLaterPages=footer)

def main():
    parser=argparse.ArgumentParser(description=__doc__)
    parser.add_argument('input',nargs='?',default='email_samples.csv')
    parser.add_argument('--output',default='phishing_analysis_report.pdf')
    args=parser.parse_args(); path=Path(args.input)
    if path.suffix.lower()=='.eml':
        rows=[read_eml(path)]
    else:
        with path.open(newline='',encoding='utf-8-sig') as f:
            rows=list(csv.DictReader(f))
    results=[assess(r) for r in rows]
    report(rows,results,Path(args.output),path.name)
    print('EMAIL RISK ANALYZER | OFFLINE AUDIT')
    print('Messages analyzed:',len(rows))
    counts=Counter(x[1] for x in results)
    for label in ('Low','Medium','High','Critical'):
        print(f'{label:8}: {counts[label]}')
    print('Report saved:',args.output)

if __name__=='__main__':
    main()
