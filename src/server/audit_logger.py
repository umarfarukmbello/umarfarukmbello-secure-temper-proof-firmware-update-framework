"""
Audit Logger

This module provides comprehensive audit logging for the firmware update system,
tracking all security-critical events and operations.
"""

import os
import json
import asyncio
import structlog
from datetime import datetime, timedelta
from typing import Dict, List, Optional, Any, Union
from pathlib import Path
from cryptography.hazmat.primitives import hashes
import hashlib

logger = structlog.get_logger(__name__)


class AuditLogger:
    """Comprehensive audit logging for firmware updates."""
    
    def __init__(self, log_path: str = "logs/"):
        """
        Initialize the audit logger.
        
        Args:
            log_path: Path to store audit logs
        """
        self.log_path = Path(log_path)
        self.log_path.mkdir(parents=True, exist_ok=True)
        
        self.logger = logger.bind(component="AuditLogger", log_path=str(self.log_path))
        
        # Log file paths
        self.main_log_file = self.log_path / "audit.log"
        self.security_log_file = self.log_path / "security.log"
        self.events_log_file = self.log_path / "events.log"
        
        # Event counters
        self.event_counts: Dict[str, int] = {}
        self.security_events: List[Dict[str, Any]] = []
        
        self.logger.info("Audit logger initialized")
    
    async def initialize(self):
        """Initialize the audit logger."""
        self.logger.info("Initializing audit logger")
        
        # Create log files if they don't exist
        for log_file in [self.main_log_file, self.security_log_file, self.events_log_file]:
            if not log_file.exists():
                log_file.touch()
        
        self.logger.info("Audit logger initialized successfully")
    
    async def log_event(self, event_type: str, details: Dict[str, Any], 
                       severity: str = "INFO", user_id: Optional[str] = None,
                       device_id: Optional[str] = None) -> bool:
        """
        Log an audit event.
        
        Args:
            event_type: Type of event
            details: Event details
            severity: Event severity (DEBUG, INFO, WARNING, ERROR, CRITICAL)
            user_id: Optional user identifier
            device_id: Optional device identifier
            
        Returns:
            True if successfully logged
        """
        try:
            # Create event record
            event = {
                'timestamp': datetime.utcnow().isoformat() + 'Z',
                'event_type': event_type,
                'severity': severity,
                'user_id': user_id,
                'device_id': device_id,
                'details': details,
                'event_id': self._generate_event_id(event_type, details),
                'source': 'firmware_update_system'
            }
            
            # Update counters
            self.event_counts[event_type] = self.event_counts.get(event_type, 0) + 1
            
            # Log to main log
            await self._write_log_entry(self.main_log_file, event)
            
            # Log security events separately
            if self._is_security_event(event_type):
                self.security_events.append(event)
                await self._write_log_entry(self.security_log_file, event)
            
            # Log to events log
            await self._write_log_entry(self.events_log_file, event)
            
            # Log with structlog for immediate visibility
            # FIX: Use getattr to call specific level method (e.g., self.logger.info(...))
            log_method = getattr(self.logger, severity.lower(), self.logger.info)
            log_method(
                "audit_event_logged",
                event_type=event_type,
                event_id=event['event_id'],
                user_id=user_id,
                device_id=device_id,
                details=details
            )
            
            return True
            
        except Exception as e:
            self.logger.error("Failed to log event", event_type=event_type, error=str(e))
            return False
    
    async def log_security_event(self, event_type: str, details: Dict[str, Any],
                               threat_level: str = "LOW", user_id: Optional[str] = None,
                               device_id: Optional[str] = None) -> bool:
        """
        Log a security-specific event.
        
        Args:
            event_type: Type of security event
            details: Event details
            threat_level: Threat level (LOW, MEDIUM, HIGH, CRITICAL)
            user_id: Optional user identifier
            device_id: Optional device identifier
            
        Returns:
            True if successfully logged
        """
        return await self.log_event(
            event_type=f"SECURITY_{event_type}",
            details={**details, 'threat_level': threat_level},
            severity="WARNING" if threat_level in ["HIGH", "CRITICAL"] else "INFO",
            user_id=user_id,
            device_id=device_id
        )
    
    async def log_firmware_operation(self, operation: str, package_id: str,
                                   device_id: Optional[str] = None,
                                   success: bool = True, error_details: Optional[str] = None) -> bool:
        """
        Log a firmware operation.
        
        Args:
            operation: Type of operation (create, distribute, install, verify, rollback)
            package_id: Package identifier
            device_id: Optional device identifier
            success: Whether the operation was successful
            error_details: Optional error details
            
        Returns:
            True if successfully logged
        """
        severity = "ERROR" if not success else "INFO"
        event_type = f"FIRMWARE_{operation.upper()}"
        
        details = {
            'package_id': package_id,
            'success': success
        }
        
        if error_details:
            details['error_details'] = error_details
        
        return await self.log_event(
            event_type=event_type,
            details=details,
            severity=severity,
            device_id=device_id
        )
    
    async def log_authentication_event(self, auth_type: str, user_id: str,
                                     success: bool, ip_address: Optional[str] = None) -> bool:
        """
        Log an authentication event.
        
        Args:
            auth_type: Type of authentication (login, api_key, certificate)
            user_id: User identifier
            success: Whether authentication was successful
            ip_address: Optional IP address
            
        Returns:
            True if successfully logged
        """
        severity = "WARNING" if not success else "INFO"
        event_type = f"AUTH_{auth_type.upper()}"
        
        details = {
            'user_id': user_id,
            'success': success,
            'ip_address': ip_address
        }
        
        return await self.log_event(
            event_type=event_type,
            details=details,
            severity=severity,
            user_id=user_id
        )
    
    async def log_key_operation(self, operation: str, key_id: str,
                              success: bool, details: Optional[Dict[str, Any]] = None) -> bool:
        """
        Log a key management operation.
        
        Args:
            operation: Type of key operation (generate, rotate, revoke, backup, restore)
            key_id: Key identifier
            success: Whether the operation was successful
            details: Optional additional details
            
        Returns:
            True if successfully logged
        """
        severity = "ERROR" if not success else "INFO"
        event_type = f"KEY_{operation.upper()}"
        
        log_details = {
            'key_id': key_id,
            'success': success
        }
        
        if details:
            log_details.update(details)
        
        return await self.log_event(
            event_type=event_type,
            details=log_details,
            severity=severity
        )
    
    async def get_logs(self, start_time: Optional[datetime] = None,
                     end_time: Optional[datetime] = None,
                     event_types: Optional[List[str]] = None,
                     severity_filter: Optional[List[str]] = None) -> List[Dict[str, Any]]:
        """
        Get audit logs with optional filtering.
        
        Args:
            start_time: Start time for filtering
            end_time: End time for filtering
            event_types: List of event types to filter
            severity_filter: List of severity levels to filter
            
        Returns:
            List of audit log entries
        """
        logs = []
        
        # Read from main log file
        if self.main_log_file.exists():
            with open(self.main_log_file, 'r') as f:
                for line in f:
                    try:
                        log_entry = json.loads(line.strip())
                        if self._matches_filters(log_entry, start_time, end_time, event_types, severity_filter):
                            logs.append(log_entry)
                    except json.JSONDecodeError:
                        continue
        
        # Sort by timestamp
        logs.sort(key=lambda x: x['timestamp'], reverse=True)
        
        return logs
    
    async def get_security_events(self, start_time: Optional[datetime] = None,
                                end_time: Optional[datetime] = None,
                                threat_level_filter: Optional[List[str]] = None) -> List[Dict[str, Any]]:
        """
        Get security events with optional filtering.
        
        Args:
            start_time: Start time for filtering
            end_time: End time for filtering
            threat_level_filter: List of threat levels to filter
            
        Returns:
            List of security events
        """
        security_logs = []
        
        # Read from security log file
        if self.security_log_file.exists():
            with open(self.security_log_file, 'r') as f:
                for line in f:
                    try:
                        log_entry = json.loads(line.strip())
                        if self._is_security_event(log_entry['event_type']):
                            if self._matches_security_filters(log_entry, start_time, end_time, threat_level_filter):
                                security_logs.append(log_entry)
                    except json.JSONDecodeError:
                        continue
        
        # Sort by timestamp
        security_logs.sort(key=lambda x: x['timestamp'], reverse=True)
        
        return security_logs
    
    async def get_event_statistics(self, start_time: Optional[datetime] = None,
                                 end_time: Optional[datetime] = None) -> Dict[str, Any]:
        """
        Get event statistics.
        
        Args:
            start_time: Start time for statistics
            end_time: End time for statistics
            
        Returns:
            Event statistics
        """
        logs = await self.get_logs(start_time, end_time)
        
        stats = {
            'total_events': len(logs),
            'event_types': {},
            'severity_distribution': {},
            'time_range': {
                'start': start_time.isoformat() if start_time else None,
                'end': end_time.isoformat() if end_time else None
            },
            'security_events': 0,
            'error_events': 0,
            'warning_events': 0
        }
        
        for log in logs:
            event_type = log['event_type']
            severity = log['severity']
            
            # Count event types
            stats['event_types'][event_type] = stats['event_types'].get(event_type, 0) + 1
            
            # Count severities
            stats['severity_distribution'][severity] = stats['severity_distribution'].get(severity, 0) + 1
            
            # Count special categories
            if self._is_security_event(event_type):
                stats['security_events'] += 1
            if severity == 'ERROR':
                stats['error_events'] += 1
            elif severity == 'WARNING':
                stats['warning_events'] += 1
        
        return stats
    
    async def export_logs(self, export_path: str, format: str = "json",
                         start_time: Optional[datetime] = None,
                         end_time: Optional[datetime] = None) -> Dict[str, Any]:
        """
        Export audit logs to a file.
        
        Args:
            export_path: Path to export file
            format: Export format (json, csv)
            start_time: Start time for export
            end_time: End time for export
            
        Returns:
            Export results
        """
        export_path = Path(export_path)
        export_path.parent.mkdir(parents=True, exist_ok=True)
        
        logs = await self.get_logs(start_time, end_time)
        
        export_info = {
            'export_time': datetime.utcnow().isoformat(),
            'export_path': str(export_path),
            'format': format,
            'total_entries': len(logs),
            'time_range': {
                'start': start_time.isoformat() if start_time else None,
                'end': end_time.isoformat() if end_time else None
            }
        }
        
        try:
            if format.lower() == "json":
                with open(export_path, 'w') as f:
                    json.dump(logs, f, indent=2)
            elif format.lower() == "csv":
                import csv
                with open(export_path, 'w', newline='') as f:
                    writer = csv.DictWriter(f, fieldnames=[
                        'timestamp', 'event_type', 'severity', 'user_id', 
                        'device_id', 'event_id', 'source'
                    ])
                    writer.writeheader()
                    for log in logs:
                        writer.writerow(log)
            else:
                raise ValueError(f"Unsupported export format: {format}")
            
            # Calculate file hash for integrity
            file_hash = self._calculate_file_hash(export_path)
            export_info['file_hash'] = file_hash
            
            self.logger.info("Logs exported successfully", export_info=export_info)
            
            return export_info
            
        except Exception as e:
            self.logger.error("Failed to export logs", export_path=str(export_path), error=str(e))
            raise
    
    async def cleanup_logs(self, retention_days: int = 90) -> Dict[str, int]:
        """
        Clean up old log entries.
        
        Args:
            retention_days: Number of days to retain logs
            
        Returns:
            Cleanup statistics
        """
        cutoff_date = datetime.utcnow() - timedelta(days=retention_days)
        
        cleanup_stats = {
            'total_entries_before': 0,
            'entries_removed': 0,
            'entries_kept': 0
        }
        
        # Clean up main log
        cleanup_stats['total_entries_before'] = await self._cleanup_log_file(self.main_log_file, cutoff_date)
        
        # Clean up security log
        await self._cleanup_log_file(self.security_log_file, cutoff_date)
        
        # Clean up events log
        await self._cleanup_log_file(self.events_log_file, cutoff_date)
        
        # Recalculate stats
        logs = await self.get_logs()
        cleanup_stats['entries_kept'] = len(logs)
        cleanup_stats['entries_removed'] = cleanup_stats['total_entries_before'] - cleanup_stats['entries_kept']
        
        self.logger.info("Log cleanup completed", cleanup_stats=cleanup_stats)
        
        return cleanup_stats
    
    def _generate_event_id(self, event_type: str, details: Dict[str, Any]) -> str:
        """Generate a unique event ID."""
        timestamp = datetime.utcnow().isoformat()
        data_string = f"{event_type}_{timestamp}_{json.dumps(details, sort_keys=True)}"
        event_hash = hashlib.sha256(data_string.encode()).hexdigest()[:16]
        return f"evt_{event_hash}"
    
    def _is_security_event(self, event_type: str) -> bool:
        """Check if an event is a security event."""
        security_keywords = [
            'SECURITY_', 'AUTH_', 'KEY_', 'SIGNATURE_', 'ENCRYPTION_',
            'DECRYPTION_', 'CERTIFICATE_', 'ACCESS_', 'PERMISSION_'
        ]
        return any(keyword in event_type for keyword in security_keywords)
    
    def _matches_filters(self, log_entry: Dict[str, Any], start_time: Optional[datetime],
                        end_time: Optional[datetime], event_types: Optional[List[str]],
                        severity_filter: Optional[List[str]]) -> bool:
        """Check if log entry matches the specified filters."""
        timestamp = datetime.fromisoformat(log_entry['timestamp'].rstrip('Z'))
        
        # Time filters
        if start_time and timestamp < start_time:
            return False
        if end_time and timestamp > end_time:
            return False
        
        # Event type filter
        if event_types and log_entry['event_type'] not in event_types:
            return False
        
        # Severity filter
        if severity_filter and log_entry['severity'] not in severity_filter:
            return False
        
        return True
    
    def _matches_security_filters(self, log_entry: Dict[str, Any], start_time: Optional[datetime],
                                 end_time: Optional[datetime], threat_level_filter: Optional[List[str]]) -> bool:
        """Check if security log entry matches the specified filters."""
        if not self._matches_filters(log_entry, start_time, end_time, None, None):
            return False
        
        # Threat level filter
        if threat_level_filter:
            threat_level = log_entry.get('details', {}).get('threat_level')
            if threat_level and threat_level not in threat_level_filter:
                return False
        
        return True
    
    async def _write_log_entry(self, log_file: Path, event: Dict[str, Any]):
        """Write a log entry to a file."""
        with open(log_file, 'a') as f:
            json.dump(event, f)
            f.write('\n')
    
    async def _cleanup_log_file(self, log_file: Path, cutoff_date: datetime) -> int:
        """Clean up a log file by removing old entries."""
        if not log_file.exists():
            return 0
        
        # Read all entries
        entries = []
        with open(log_file, 'r') as f:
            for line in f:
                try:
                    entry = json.loads(line.strip())
                    entries.append(entry)
                except json.JSONDecodeError:
                    continue
        
        original_count = len(entries)
        
        # Filter entries
        filtered_entries = []
        for entry in entries:
            timestamp = datetime.fromisoformat(entry['timestamp'].rstrip('Z'))
            if timestamp >= cutoff_date:
                filtered_entries.append(entry)
        
        # Write back filtered entries
        with open(log_file, 'w') as f:
            for entry in filtered_entries:
                json.dump(entry, f)
                f.write('\n')
        
        return original_count
    
    def _calculate_file_hash(self, file_path: Path) -> str:
        """Calculate SHA-256 hash of a file."""
        hash_sha256 = hashlib.sha256()
        with open(file_path, "rb") as f:
            for chunk in iter(lambda: f.read(4096), b""):
                hash_sha256.update(chunk)
        return hash_sha256.hexdigest()