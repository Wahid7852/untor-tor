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
        story.append(Paragraph("Analysis Results", self.styles['SectionHeader']))
        
        # Table data
        table_data = [['Flow ID', 'Exit Node', 'Guard Node', 'Confidence', 'Timestamp']]
        
        for result in results[:50]:  # Limit to 50 for readability
            flow_id_short = result.flow_id[:8] + "..."
            exit_short = result.exit_fingerprint[:8] + "..." if result.exit_fingerprint else "N/A"
            guard_short = result.guard_fingerprint[:8] + "..." if result.guard_fingerprint else "N/A"
            confidence = f"{result.path_confidence:.2f}" if result.path_confidence else "N/A"
            timestamp = result.analysis_timestamp.strftime('%Y-%m-%d %H:%M') if result.analysis_timestamp else "N/A"
            
            table_data.append([
                flow_id_short,
                exit_short,
                guard_short,
                confidence,
                timestamp
            ])
        
        table = Table(table_data, colWidths=[1.5*inch, 1.5*inch, 1.5*inch, 1*inch, 1.5*inch])
        table.setStyle(TableStyle([
            ('BACKGROUND', (0, 0), (-1, 0), colors.grey),
            ('TEXTCOLOR', (0, 0), (-1, 0), colors.whitesmoke),
            ('ALIGN', (0, 0), (-1, -1), 'CENTER'),
            ('FONTNAME', (0, 0), (-1, 0), 'Helvetica-Bold'),
            ('FONTSIZE', (0, 0), (-1, 0), 10),
            ('BOTTOMPADDING', (0, 0), (-1, 0), 12),
            ('BACKGROUND', (0, 1), (-1, -1), colors.beige),
            ('GRID', (0, 0), (-1, -1), 1, colors.black)
        ]))
        
        story.append(table)
        story.append(Spacer(1, 0.3*inch))
        
        # Detailed results
        story.append(Paragraph("Detailed Analysis", self.styles['SectionHeader']))
        
        for i, result in enumerate(results[:10], 1):  # Limit to 10 detailed
            story.append(Paragraph(f"Flow {i}", self.styles['Heading3']))
            story.append(Paragraph(f"Flow ID: {result.flow_id}", self.styles['Normal']))
            story.append(Paragraph(f"Exit Node: {result.exit_fingerprint or 'N/A'}", self.styles['Normal']))
            story.append(Paragraph(f"Guard Node: {result.guard_fingerprint or 'N/A'}", self.styles['Normal']))
            story.append(Paragraph(f"Path Confidence: {result.path_confidence:.2%}" if result.path_confidence else "Path Confidence: N/A", self.styles['Normal']))
            story.append(Paragraph(f"Exit Match Score: {result.exit_match_score:.2f}" if result.exit_match_score else "Exit Match Score: N/A", self.styles['Normal']))
            story.append(Spacer(1, 0.1*inch))
        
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

