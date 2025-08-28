#!/usr/bin/env python3
"""
PII Detector and Redactor for Flipkart ISCP 2.0 Challenge
Usage: python3 detector_full_candidate_name.py iscp_pii_dataset.csv
"""

import csv
import json
import re
import sys
from typing import Dict, List, Tuple, Any

class PIIDetectorRedactor:
    def __init__(self):
        # Regex patterns for PII detection
        self.phone_pattern = re.compile(r'\b\d{10}\b')  # 10-digit phone numbers
        self.aadhar_pattern = re.compile(r'\b\d{12}\b')  # 12-digit Aadhar numbers  
        self.passport_pattern = re.compile(r'\b[A-Z]\d{7}\b')  # Passport format like P1234567
        # UPI pattern: more specific to avoid matching regular emails
        self.upi_pattern = re.compile(r'\b(?:\d{10}@[a-z]+|[a-z0-9]{3,15}@(?:paytm|ybl|okaxis|icici|sbi|hdfc|axis|kotak|ibl|phonepe|axisbank|hdfcbank|yesbank|unionbank|indianbank|canara|pnb|federal|andhra|karnataka|punjab|maharashtra))\b')
        self.email_pattern = re.compile(r'\b[a-zA-Z0-9._%+-]+@[a-zA-Z0-9.-]+\.[a-zA-Z]{2,}\b')
        self.ip_pattern = re.compile(r'\b(?:\d{1,3}\.){3}\d{1,3}\b')  # IP address pattern
        
    def is_standalone_pii(self, key: str, value: str) -> bool:
        """Check if a single field contains standalone PII"""
        value = str(value)
        
        # Phone number (10 digits)
        if key == 'phone' or (len(value) == 10 and value.isdigit()):
            return True
            
        # Aadhar number (12 digits)  
        if key == 'aadhar' or (len(value) == 12 and value.isdigit()):
            return True
            
        # Passport number
        if key == 'passport' or self.passport_pattern.match(value):
            return True
            
        # UPI ID - more specific matching to avoid email false positives
        if key == 'upi_id':
            return True
        elif '@' in value and not '.' in value.split('@')[1]:  # UPI typically don't have dots after @
            # Check if it matches known UPI patterns
            if self.upi_pattern.match(value.lower()):
                return True
            
        return False
    
    def get_combinatorial_fields(self, data: Dict[str, Any]) -> List[str]:
        """Get list of combinatorial PII fields present in the data"""
        found_fields = []
        
        for key, value in data.items():
            value = str(value)
            
            # Full name (both first and last name together, not just a single name)
            if key == 'name' and ' ' in value.strip() and len(value.strip().split()) >= 2:
                found_fields.append('name')
                
            # Email address
            elif key == 'email' and self.email_pattern.match(value):
                found_fields.append('email')
                
            # Physical address (contains street, city, pincode - comprehensive address)
            elif key == 'address' and ',' in value and any(char.isdigit() for char in value):
                found_fields.append('address')
                
            # IP address when tied to user context
            elif key == 'ip_address' and self.ip_pattern.match(value):
                found_fields.append('ip_address')
                
            # Device ID when tied to user context
            elif key == 'device_id' and len(value) > 3:
                found_fields.append('device_id')
        
        return found_fields
    
    def has_combinatorial_pii(self, data: Dict[str, Any]) -> bool:
        """Check if record has combinatorial PII (2+ combinatorial fields)"""
        combinatorial_fields = self.get_combinatorial_fields(data)
        return len(combinatorial_fields) >= 2
    
    def redact_value(self, key: str, value: str) -> str:
        """Redact PII values appropriately"""
        value = str(value)
        
        # Phone number redaction
        if key == 'phone' or (len(value) == 10 and value.isdigit()):
            return f"{value[:2]}XXXXXX{value[-2:]}"
        
        # Aadhar redaction  
        if key == 'aadhar' or (len(value) == 12 and value.isdigit()):
            return f"{value[:3]}XXXXXXX{value[-2:]}"
        
        # Passport redaction
        if key == 'passport' or self.passport_pattern.match(value):
            return f"{value[0]}XXXXXXX"
            
        # UPI ID redaction
        if key == 'upi_id' or (self.is_standalone_pii('upi_id_check', value) and '@' in value):
            if '@' in value:
                parts = value.split('@')
                return f"{parts[0][:2]}XXX@{parts[1]}"
            else:
                return "[REDACTED_UPI]"
        
        # Name redaction (for combinatorial PII)
        if key == 'name' and ' ' in value:
            parts = value.split()
            if len(parts) >= 2:
                return f"{parts[0][0]}XXX {parts[-1][0]}XXX"
        
        # Email redaction (for combinatorial PII)  
        if key == 'email' and '@' in value:
            local, domain = value.split('@', 1)
            return f"{local[:2]}XXX@{domain}"
        
        # Address redaction (for combinatorial PII)
        if key == 'address':
            return "[REDACTED_ADDRESS]"
            
        # IP address redaction (for combinatorial PII)
        if key == 'ip_address':
            return "[REDACTED_IP]"
            
        # Device ID redaction (for combinatorial PII)  
        if key == 'device_id':
            return "[REDACTED_DEVICE_ID]"
        
        return value
    
    def process_record(self, record_data: Dict[str, Any]) -> Tuple[Dict[str, Any], bool]:
        """Process a single record and return redacted data and PII flag"""
        is_pii = False
        redacted_data = {}
        
        # First check for standalone PII
        for key, value in record_data.items():
            if self.is_standalone_pii(key, value):
                is_pii = True
                redacted_data[key] = self.redact_value(key, value)
            else:
                redacted_data[key] = value
        
        # If no standalone PII found, check for combinatorial PII
        if not is_pii:
            combinatorial_fields = self.get_combinatorial_fields(record_data)
            if len(combinatorial_fields) >= 2:
                is_pii = True
                # Redact all combinatorial PII fields
                for key, value in record_data.items():
                    if key in combinatorial_fields:
                        redacted_data[key] = self.redact_value(key, value)
                    else:
                        redacted_data[key] = value
                
        return redacted_data, is_pii

def main():
    if len(sys.argv) != 2:
        print("Usage: python3 detector_full_candidate_name.py <input_csv_file>")
        sys.exit(1)
    
    input_file = sys.argv[1]
    output_file = 'redacted_output_candidate_full_name.csv'
    
    detector = PIIDetectorRedactor()
    
    results = []
    pii_count = 0
    total_count = 0
    
    try:
        with open(input_file, 'r') as f:
            reader = csv.reader(f)
            header = next(reader)  # Skip header
            
            for row in reader:
                record_id, json_data = row
                total_count += 1
                
                try:
                    # Parse JSON data
                    data = json.loads(json_data)
                    
                    # Process the record
                    redacted_data, is_pii = detector.process_record(data)
                    
                    if is_pii:
                        pii_count += 1
                    
                    # Convert back to JSON string
                    redacted_json = json.dumps(redacted_data)
                    
                    results.append([record_id, redacted_json, str(is_pii)])
                    
                except Exception as e:
                    print(f"Error processing record {record_id}: {e}")
                    # For malformed JSON, mark as non-PII and keep original
                    results.append([record_id, json_data, "False"])
        
        # Write output CSV
        with open(output_file, 'w', newline='') as f:
            writer = csv.writer(f)
            writer.writerow(['record_id', 'redacted_data_json', 'is_pii'])
            writer.writerows(results)
        
        print(f"Processing complete!")
        print(f"Total records processed: {total_count}")
        print(f"Records with PII: {pii_count}")
        print(f"PII percentage: {pii_count/total_count*100:.1f}%")
        print(f"Output written to: {output_file}")
        
    except FileNotFoundError:
        print(f"Error: Input file '{input_file}' not found.")
        sys.exit(1)
    except Exception as e:
        print(f"Error: {e}")
        sys.exit(1)

if __name__ == "__main__":
    main()

