"""
PDF report generator for analysis results
"""
from reportlab.lib.pagesizes import letter, A4
from reportlab.lib.styles import getSampleStyleSheet, ParagraphStyle
from reportlab.lib.units import inch
from reportlab.platypus import SimpleDocTemplate, Paragraph, Spacer, Table, TableStyle, PageBreak
from reportlab.lib import colors
from reportlab.lib.enums import TA_CENTER, TA_LEFT
from typing import List, Dict, Optional
from database.models import AnalysisResult, Flow, Relay
from datetime import datetime
from app.services.digital_signature import DigitalSignature
import json
import os


class ReportGenerator:
    """Generate PDF reports for analysis results"""
    
    def __init__(self):
        self.styles = getSampleStyleSheet()
        self._setup_custom_styles()
    
    def _setup_custom_styles(self):
        """Setup custom paragraph styles"""
        self.styles.add(ParagraphStyle(
            name='CustomTitle',
            parent=self.styles['Heading1'],
            fontSize=24,
            textColor=colors.HexColor('#1a1a1a'),
            spaceAfter=30,
            alignment=TA_CENTER
        ))
        
        self.styles.add(ParagraphStyle(
            name='SectionHeader',
            parent=self.styles['Heading2'],
            fontSize=16,
            textColor=colors.HexColor('#2c3e50'),
            spaceAfter=12,
            spaceBefore=12
        ))
    
    def generate_report(
        self,
        results: List[AnalysisResult],
        output_path: str,
        session_name: Optional[str] = None,
        include_signature: bool = True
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
        story.append(Paragraph(
            f"This report contains analysis results for {len(results)} network flows. "
            "Each flow has been analyzed to detect Tor traffic patterns and correlate "
            "with Tor exit nodes. Probable guard nodes have been estimated using "
            "Bayesian inference and path reconstruction algorithms.",
            self.styles['Normal']
        ))
        story.append(Spacer(1, 0.2*inch))
        
        # Results table
        story.append(Paragraph("Analysis Results (Overview)", self.styles['SectionHeader']))

        # Table data with full identifiers and precise values
        table_data = [['Flow ID', 'Exit Fingerprint', 'Guard Fingerprint', 'Path Confidence', 'Exit Match', 'Timestamp']]

        for result in results[:100]:  # show more rows, still bounded
            flow_id_full = result.flow_id or "N/A"
            exit_full = result.exit_fingerprint or "N/A"
            guard_full = result.guard_fingerprint or "N/A"
            path_conf = (f"{result.path_confidence:.4f}" if result.path_confidence is not None else "N/A")
            exit_match = (f"{result.exit_match_score:.4f}" if result.exit_match_score is not None else "N/A")
            timestamp = result.analysis_timestamp.strftime('%Y-%m-%d %H:%M:%S') if result.analysis_timestamp else "N/A"

            table_data.append([
                flow_id_full,
                exit_full,
                guard_full,
                path_conf,
                exit_match,
                timestamp
            ])

        # wider columns to avoid truncation and allow wrapping
        table = Table(table_data, colWidths=[2.8*inch, 2.8*inch, 2.8*inch, 1.2*inch, 1.2*inch, 1.8*inch])
        table.setStyle(TableStyle([
            ('BACKGROUND', (0, 0), (-1, 0), colors.grey),
            ('TEXTCOLOR', (0, 0), (-1, 0), colors.whitesmoke),
            ('ALIGN', (0, 0), (-1, 0), 'CENTER'),
            ('ALIGN', (0, 1), (-1, -1), 'LEFT'),
            ('FONTNAME', (0, 0), (-1, 0), 'Helvetica-Bold'),
            ('FONTSIZE', (0, 0), (-1, 0), 10),
            ('BOTTOMPADDING', (0, 0), (-1, 0), 12),
            ('BACKGROUND', (0, 1), (-1, -1), colors.whitesmoke),
            ('GRID', (0, 0), (-1, -1), 1, colors.black)
        ]))
        
        story.append(table)
        story.append(Spacer(1, 0.3*inch))
        
        # Detailed results with full reasoning and device data
        story.append(Paragraph("Detailed Analysis", self.styles['SectionHeader']))

        for i, result in enumerate(results[:20], 1):  # show more detailed items, still bounded
            story.append(Paragraph(f"Flow {i}", self.styles['Heading3']))
            story.append(Paragraph(f"Flow ID: {result.flow_id}", self.styles['Normal']))
            story.append(Paragraph(f"Exit Fingerprint: {result.exit_fingerprint or 'N/A'}", self.styles['Normal']))
            story.append(Paragraph(f"Guard Fingerprint: {result.guard_fingerprint or 'N/A'}", self.styles['Normal']))
            story.append(Paragraph(
                f"Path Confidence: {result.path_confidence*100:.4f}%" if result.path_confidence is not None else "Path Confidence: N/A",
                self.styles['Normal']
            ))
            story.append(Paragraph(
                f"Exit Match Score: {result.exit_match_score:.4f}" if result.exit_match_score is not None else "Exit Match Score: N/A",
                self.styles['Normal']
            ))
            # Include guard confidence if present
            try:
                from database.models import AnalysisResult as AR
                if hasattr(result, 'guard_confidence') and result.guard_confidence is not None:
                    story.append(Paragraph(f"Guard Confidence: {result.guard_confidence*100:.4f}%", self.styles['Normal']))
            except Exception:
                pass

            # Include path reasoning if present
            try:
                import json
                reasoning = result.path_reasoning if isinstance(result.path_reasoning, dict) else json.loads(result.path_reasoning or '{}')
                if reasoning:
                    story.append(Spacer(1, 0.05*inch))
                    story.append(Paragraph("Reasoning:", self.styles['Heading4']))
                    if 'exit_selection' in reasoning:
                        story.append(Paragraph(f"- Exit selection: {reasoning.get('exit_selection')}", self.styles['Normal']))
                    cb = reasoning.get('confidence_breakdown', {})
                    if cb:
                        exit_sim = cb.get('exit_similarity')
                        guard_conf = cb.get('guard_confidence')
                        device_conf = cb.get('device_attribution_confidence')
                        weights = cb.get('weights', {})
                        if exit_sim is not None:
                            story.append(Paragraph(f"- Exit similarity: {exit_sim*100:.4f}%", self.styles['Normal']))
                        if guard_conf is not None:
                            story.append(Paragraph(f"- Guard confidence: {guard_conf*100:.4f}%", self.styles['Normal']))
                        if device_conf is not None:
                            story.append(Paragraph(f"- Device attribution: {device_conf*100:.4f}%", self.styles['Normal']))
                        if weights:
                            story.append(Paragraph(f"- Weights: {weights}", self.styles['Normal']))
                    lows = reasoning.get('low_confidence_reasons', [])
                    if lows:
                        story.append(Paragraph(f"- Factors lowering confidence: {', '.join(lows)}", self.styles['Normal']))
            except Exception:
                pass

            # include device attribution block if present
            try:
                if result.side_channel_correlation:
                    sc = result.side_channel_correlation if isinstance(result.side_channel_correlation, dict) else json.loads(result.side_channel_correlation)
                    story.append(Spacer(1, 0.05*inch))
                    story.append(Paragraph("Device Attribution (Side-channel)", self.styles['Heading4']))
                    for k in ['probable_same_device', 'correlation_score', 'os_fingerprint_match', 'nic_behavior_match', 'timing_correlations_count']:
                        if k in sc:
                            story.append(Paragraph(f"- {k.replace('_',' ').title()}: {sc[k]}", self.styles['Normal']))
            except Exception:
                pass

            story.append(Spacer(1, 0.15*inch))
        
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

