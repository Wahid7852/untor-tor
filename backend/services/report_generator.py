from reportlab.lib.pagesizes import letter
from reportlab.lib.styles import getSampleStyleSheet, ParagraphStyle
from reportlab.lib.units import inch
from reportlab.platypus import SimpleDocTemplate, Paragraph, Spacer, HRFlowable, ListFlowable, ListItem, PageBreak
from reportlab.lib import colors
from reportlab.lib.enums import TA_CENTER
from typing import List, Dict, Optional
from database.models import AnalysisResult
from datetime import datetime
from app.services.digital_signature import DigitalSignature
import json


class ReportGenerator:
    
    def __init__(self):
        self.styles = getSampleStyleSheet()
        self._setup_custom_styles()
    
    def _setup_custom_styles(self):
        self.styles.add(ParagraphStyle(name='CustomTitle', parent=self.styles['Heading1'], fontSize=24, textColor=colors.HexColor('#1a1a1a'), spaceAfter=30, alignment=TA_CENTER))
        self.styles.add(ParagraphStyle(name='SectionHeader', parent=self.styles['Heading2'], fontSize=18, textColor=colors.HexColor('#2c3e50'), spaceAfter=14, spaceBefore=14))
        self.styles.add(ParagraphStyle(name='Readable', parent=self.styles['Normal'], fontSize=11, leading=14, spaceAfter=6))
        self.styles.add(ParagraphStyle(name='Muted', parent=self.styles['Normal'], fontSize=10, textColor=colors.HexColor('#666666')))
        self.styles.add(ParagraphStyle(name='CardHeader', parent=self.styles['Heading4'], fontSize=12, textColor=colors.HexColor('#34495e')))
    
    def generate_report(
        self,
        results: List[AnalysisResult],
        output_path: str,
        session_name: Optional[str] = None,
        include_signature: bool = True,
        relay_metadata: Optional[Dict[str, Dict[str, str]]] = None
    ) -> Dict:
        """Generate PDF report for analysis results with digital signature"""
        doc = SimpleDocTemplate(output_path, pagesize=letter)
        story = []
        
        # Title
        story.append(Paragraph("Tor Traffic Analysis Report", self.styles['CustomTitle']))
        story.append(Spacer(1, 0.2*inch))
        
        # Metadata
        generation_time = datetime.now()
        story.append(Paragraph(f"Generated: {generation_time.strftime('%Y-%m-%d %H:%M:%S')}", self.styles['Normal']))
        if session_name:
            story.append(Paragraph(f"Session: {session_name}", self.styles['Normal']))
        story.append(Paragraph(f"Total Flows Analyzed: {len(results)}", self.styles['Normal']))
        story.append(Spacer(1, 0.3*inch))
        
        # Summary
        story.append(Paragraph("Executive Summary", self.styles['SectionHeader']))
        story.append(Paragraph(f"This report summarizes {len(results)} flows. We identify which traffic likely used Tor, and which Tor nodes were involved. Confidence expresses how sure we are.", self.styles['Readable']))
        story.append(Spacer(1, 0.1*inch))
        story.append(Paragraph("How to read this report:", self.styles['CardHeader']))
        story.append(ListFlowable([
            ListItem(Paragraph("Path Confidence: overall certainty about the guard → middle → exit path.", self.styles['Readable'])),
            ListItem(Paragraph("Exit Match: how closely the timing matches a specific exit node.", self.styles['Readable'])),
            ListItem(Paragraph("Reasoning: plain-language bullets explaining why a path is recommended.", self.styles['Readable']))
        ], bulletType='bullet', start='disc', leftIndent=18))
        story.append(Spacer(1, 0.2*inch))
        story.append(PageBreak())
        
        # Overview cards (no table): compact, printable blocks per flow
        story.append(Paragraph("Analysis Results (Overview)", self.styles['SectionHeader']))
        for result in results[:40]:
            flow_id_full = result.flow_id or "N/A"
            exit_full = result.exit_fingerprint or "N/A"
            guard_full = result.guard_fingerprint or "N/A"
            middle_full = getattr(result, 'middle_fingerprint', None) or "N/A"
            path_conf_pct = f"{(result.path_confidence or 0)*100:.4f}%"
            exit_match = (f"{result.exit_match_score:.4f}" if result.exit_match_score is not None else "N/A")
            timestamp = result.analysis_timestamp.strftime('%Y-%m-%d %H:%M:%S') if result.analysis_timestamp else "N/A"

            story.append(HRFlowable(width="100%", thickness=0.8, color=colors.HexColor('#cccccc')))
            story.append(Spacer(1, 0.08*inch))
            story.append(Paragraph(f"<b>Flow:</b> {flow_id_full} • <b>Time:</b> {timestamp}", self.styles['Readable']))
            def fmt_relay(fp):
                meta = (relay_metadata or {}).get(fp or "", {})
                meta_str = ""
                if meta:
                    parts = [meta.get("nickname") or "", meta.get("ip_address") or "", meta.get("country") or ""]
                    meta_str = " (" + ", ".join([p for p in parts if p]) + ")"
                return (fp or "N/A") + meta_str
            story.append(Paragraph(f"<b>Exit:</b> {fmt_relay(exit_full)} • <b>Guard:</b> {fmt_relay(guard_full)} • <b>Middle:</b> {fmt_relay(middle_full)}", self.styles['Readable']))
            story.append(Paragraph(f"<b>Path Confidence:</b> {path_conf_pct} • <b>Exit Match:</b> {exit_match}", self.styles['Readable']))

            bullets = []
            try:
                reasoning = result.path_reasoning if isinstance(result.path_reasoning, dict) else json.loads(result.path_reasoning or '{}')
                cb = reasoning.get('confidence_breakdown', {}) if reasoning else {}
                exit_sim = cb.get('exit_similarity')
                guard_conf = cb.get('guard_confidence')
                device_conf = cb.get('device_attribution_confidence')
                weights = cb.get('weights', {})
                low_reasons = reasoning.get('low_confidence_reasons', []) if reasoning else []

                if exit_sim is not None:
                    bullets.append(f"Exit match {exit_sim*100:.4f}% (weight {weights.get('exit', 'n/a')})")
                if guard_conf is not None:
                    bullets.append(f"Guard estimate {guard_conf*100:.4f}% (weight {weights.get('guard', 'n/a')})")
                if device_conf is not None:
                    bullets.append(f"Device clues {device_conf*100:.4f}% (weight {weights.get('device_blend', 'n/a')})")
                if low_reasons:
                    bullets.append("Factors lowering confidence: " + ", ".join(low_reasons))
            except Exception:
                pass

            if bullets:
                story.append(Spacer(1, 0.04*inch))
                story.append(ListFlowable(
                    [ListItem(Paragraph(f"• {b}", self.styles['Readable'])) for b in bullets],
                    bulletType='bullet',
                    start='disc',
                    leftIndent=18
                ))
            story.append(Spacer(1, 0.04*inch))
            story.append(Paragraph(
                f"<b>Likely Path:</b> {guard_full} → {middle_full} → {exit_full}. Rationale: weights favor exit timing similarity; guard probability blended with device attribution.",
                self.styles['Readable']
            ))
            story.append(Spacer(1, 0.18*inch))
        story.append(PageBreak())
        
        # Detailed results with full reasoning and device data
        story.append(Paragraph("Detailed Analysis", self.styles['SectionHeader']))

        for i, result in enumerate(results[:20], 1):  # show more detailed items, still bounded
            story.append(Paragraph(f"Flow {i}", self.styles['CardHeader']))
            story.append(Paragraph(f"Flow ID: {result.flow_id}", self.styles['Readable']))
            story.append(Paragraph(f"Exit Fingerprint: {result.exit_fingerprint or 'N/A'}", self.styles['Readable']))
            story.append(Paragraph(f"Guard Fingerprint: {result.guard_fingerprint or 'N/A'}", self.styles['Readable']))
            story.append(Paragraph(
                f"Path Confidence: {result.path_confidence*100:.4f}%" if result.path_confidence is not None else "Path Confidence: N/A",
                self.styles['Readable']
            ))
            story.append(Paragraph(
                f"Exit Match Score: {result.exit_match_score:.4f}" if result.exit_match_score is not None else "Exit Match Score: N/A",
                self.styles['Readable']
            ))
            try:
                from database.models import AnalysisResult as AR
                if hasattr(result, 'guard_confidence') and result.guard_confidence is not None:
                    story.append(Paragraph(f"Guard Confidence: {result.guard_confidence*100:.4f}%", self.styles['Readable']))
            except Exception:
                pass

            try:
                import json
                reasoning = result.path_reasoning if isinstance(result.path_reasoning, dict) else json.loads(result.path_reasoning or '{}')
                if reasoning:
                    story.append(Spacer(1, 0.05*inch))
                    story.append(Paragraph("Reasoning:", self.styles['CardHeader']))
                    if 'exit_selection' in reasoning:
                        story.append(Paragraph(f"- Exit selection: {reasoning.get('exit_selection')}", self.styles['Readable']))
                    cb = reasoning.get('confidence_breakdown', {})
                    if cb:
                        exit_sim = cb.get('exit_similarity')
                        guard_conf = cb.get('guard_confidence')
                        device_conf = cb.get('device_attribution_confidence')
                        weights = cb.get('weights', {})
                        if exit_sim is not None:
                            story.append(Paragraph(f"- Exit match: {exit_sim*100:.4f}%", self.styles['Readable']))
                        if guard_conf is not None:
                            story.append(Paragraph(f"- Guard estimate: {guard_conf*100:.4f}%", self.styles['Readable']))
                        if device_conf is not None:
                            story.append(Paragraph(f"- Device clues: {device_conf*100:.4f}%", self.styles['Readable']))
                        if weights:
                            story.append(Paragraph(f"- Weights: {weights}", self.styles['Readable']))
                    lows = reasoning.get('low_confidence_reasons', [])
                    if lows:
                        story.append(Paragraph(f"- Factors lowering confidence: {', '.join(lows)}", self.styles['Readable']))
            except Exception:
                pass

            try:
                if result.side_channel_correlation:
                    sc = result.side_channel_correlation if isinstance(result.side_channel_correlation, dict) else json.loads(result.side_channel_correlation)
                    story.append(Spacer(1, 0.05*inch))
                    story.append(Paragraph("Device Attribution (Side-channel)", self.styles['CardHeader']))
                    for k in ['probable_same_device', 'correlation_score', 'os_fingerprint_match', 'nic_behavior_match', 'timing_correlations_count']:
                        if k in sc:
                            story.append(Paragraph(f"- {k.replace('_',' ').title()}: {sc[k]}", self.styles['Readable']))
            except Exception:
                pass

            story.append(Spacer(1, 0.15*inch))
        story.append(PageBreak())

        # Final Summary: path suggestions with reasoning snippets
        story.append(Spacer(1, 0.2*inch))
        story.append(Paragraph("Final Summary", self.styles['SectionHeader']))
        for result in results[:40]:
            exit_full = result.exit_fingerprint or "N/A"
            guard_full = result.guard_fingerprint or "N/A"
            middle_full = getattr(result, 'middle_fingerprint', None) or "N/A"
            path_conf_pct = f"{(result.path_confidence or 0)*100:.4f}%"
            rationale = []
            try:
                reasoning = result.path_reasoning if isinstance(result.path_reasoning, dict) else json.loads(result.path_reasoning or '{}')
                cb = reasoning.get('confidence_breakdown', {}) if reasoning else {}
                if cb.get('exit_similarity') is not None:
                    rationale.append(f"exit similarity {cb['exit_similarity']*100:.4f}%")
                if cb.get('guard_confidence') is not None:
                    rationale.append(f"guard confidence {cb['guard_confidence']*100:.4f}%")
                if cb.get('device_attribution_confidence') is not None:
                    rationale.append(f"device attribution {cb['device_attribution_confidence']*100:.4f}%")
            except Exception:
                pass
            because = "; ".join(rationale) if rationale else "combined evidence from timing and routing models"
            def fmt_relay(fp):
                meta = (relay_metadata or {}).get(fp or "", {})
                meta_str = ""
                if meta:
                    parts = [meta.get("nickname") or "", meta.get("ip_address") or "", meta.get("country") or ""]
                    meta_str = " (" + ", ".join([p for p in parts if p]) + ")"
                return (fp or "N/A") + meta_str
            story.append(Paragraph(
                f"<b>Flow {result.flow_id}:</b> {fmt_relay(guard_full)} → {fmt_relay(middle_full)} → {fmt_relay(exit_full)} "
                f"({path_conf_pct}). Because {because}.",
                self.styles['Readable']
            ))
            story.append(Spacer(1, 0.08*inch))
        
        # Build PDF
        doc.build(story)
        
        # Create digital signature
        report_metadata = {
            "file_path": output_path,
            "generation_time": generation_time.isoformat(),
            "session_name": session_name,
            "total_flows": len(results),
            "file_hash": DigitalSignature.hash_file(output_path)
        }
        
        signature_data = None
        if include_signature:
            signature_data = DigitalSignature.create_signature(report_metadata)
            
            # Save signature to JSON file
            signature_path = output_path.replace(".pdf", "_signature.json")
            with open(signature_path, "w") as f:
                json.dump({
                    "report_metadata": report_metadata,
                    "signature": signature_data
                }, f, indent=2)
        
        print(f"Generated report: {output_path}")
        if signature_data:
            print(f"Digital signature: {output_path.replace('.pdf', '_signature.json')}")
        
        return {
            "report_path": output_path,
            "signature_path": output_path.replace(".pdf", "_signature.json") if include_signature else None,
            "signature": signature_data
        }

