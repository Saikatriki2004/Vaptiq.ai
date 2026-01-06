import os
import json
import redis
from datetime import datetime

class DatabaseLogger:
    """
    Logs scan events and status updates to Redis.
    This allows the API to read real-time progress from the background worker.
    """
    def __init__(self, scan_id: str):
        self.scan_id = scan_id
        # Connect to Redis
        redis_url = os.getenv("REDIS_URL", "redis://localhost:6379/0")
        self.redis_client = redis.from_url(redis_url, decode_responses=True)
        
    def log(self, level: str, message: str):
        """
        Append a log message to the scan's log list in Redis.
        """
        timestamp = datetime.now().isoformat()
        log_entry = f"[{timestamp}] [{level}] {message}"
        
        # Push to the end of the list
        key = f"scan:{self.scan_id}:logs"
        self.redis_client.rpush(key, log_entry)
        
        # Set expiration (e.g., 24 hours) to prevent clutter
        self.redis_client.expire(key, 86400)
        print(log_entry) # Also print to stdout for Docker logs

    def update_status(self, status: str):
        """
        Update the scan status in Redis.
        """
        key = f"scan:{self.scan_id}:status"
        self.redis_client.set(key, status)
        self.redis_client.expire(key, 86400)
        
    def save_vulnerabilities(self, vulnerabilities: list):
        """
        Save found vulnerabilities to Redis.
        """
        key = f"scan:{self.scan_id}:vulnerabilities"
        # Serialize list of dicts to JSON string
        self.redis_client.set(key, json.dumps(vulnerabilities))
        self.redis_client.expire(key, 86400)
        
    def update_phase(self, phase: str):
        """
        Update the current scan phase (RUNNING, VERIFYING, COMPLETED, CANCELLED, FAILED, TIMEOUT).
        """
        key = f"scan:{self.scan_id}:phase"
        self.redis_client.set(key, phase)
        self.redis_client.expire(key, 86400)
        self.log("SYSTEM", f"Phase updated to: {phase}")
        
    def update_progress(self, percentage: int):
        """
        Update the scan progress percentage (0-100).
        """
        key = f"scan:{self.scan_id}:progress"
        self.redis_client.set(key, str(percentage))
        self.redis_client.expire(key, 86400)
        
    def update_vulnerability_status(self, vuln_title: str, new_status: str, additional_fields: dict = None) -> bool:
        """
        Atomically update a specific vulnerability's status in the stored list.
        
        Uses Redis WATCH/MULTI/EXEC for optimistic locking to prevent race conditions
        when multiple verification tasks update the same vulnerability list concurrently.
        
        Args:
            vuln_title: The title of the vulnerability to update (used as identifier)
            new_status: New status value (e.g., "AI_CONFIRMED", "AI_REJECTED")
            additional_fields: Optional dict of additional fields to update on the vulnerability
            
        Returns:
            True if update succeeded, False if transaction was aborted (concurrent modification)
        """
        key = f"scan:{self.scan_id}:vulnerabilities"
        max_retries = 3
        
        for attempt in range(max_retries):
            try:
                # Create a pipeline with WATCH for optimistic locking
                with self.redis_client.pipeline() as pipe:
                    # WATCH the key - transaction will abort if key changes before EXEC
                    pipe.watch(key)
                    
                    # Get current data
                    current_data = pipe.get(key)
                    
                    if current_data is None:
                        pipe.unwatch()
                        self.log("ATOMIC_UPDATE", f"No vulnerabilities found for scan, cannot update {vuln_title}")
                        return False
                    
                    # Parse the JSON array
                    vulnerabilities = json.loads(current_data)
                    
                    # Find and update the matching vulnerability
                    updated = False
                    for vuln in vulnerabilities:
                        if vuln.get("title") == vuln_title:
                            vuln["status"] = new_status
                            vuln["ai_verified"] = (new_status == "AI_CONFIRMED")
                            vuln["verification_timestamp"] = datetime.now().isoformat()
                            
                            # Apply any additional fields
                            if additional_fields:
                                vuln.update(additional_fields)
                            
                            updated = True
                            break
                    
                    if not updated:
                        pipe.unwatch()
                        self.log("ATOMIC_UPDATE", f"Vulnerability not found: {vuln_title}")
                        return False
                    
                    # Start transaction block
                    pipe.multi()
                    
                    # Write updated data
                    pipe.set(key, json.dumps(vulnerabilities))
                    pipe.expire(key, 86400)
                    
                    # Execute transaction - will raise WatchError if key was modified
                    pipe.execute()
                    
                    self.log("ATOMIC_UPDATE", f"Successfully updated {vuln_title} to status: {new_status}")
                    return True
                    
            except redis.WatchError:
                # Another process modified the data - retry
                self.log("ATOMIC_UPDATE", f"Concurrent modification detected, retrying... (attempt {attempt + 1}/{max_retries})")
                continue
            except json.JSONDecodeError as e:
                self.log("ATOMIC_UPDATE", f"Failed to parse vulnerabilities JSON: {str(e)}")
                return False
            except Exception as e:
                self.log("ATOMIC_UPDATE", f"Unexpected error during atomic update: {str(e)}")
                return False
        
        self.log("ATOMIC_UPDATE", f"Failed to update {vuln_title} after {max_retries} retries due to contention")
        return False
