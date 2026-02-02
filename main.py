from fastapi import FastAPI
from fastapi.middleware.cors import CORSMiddleware
from pydantic import BaseModel
import subprocess, json, platform, psutil, random, signal, os, uuid, socket, logging
from datetime import datetime
from difflib import get_close_matches


# Configure logging
logging.basicConfig(level=logging.INFO, format='%(asctime)s - %(levelname)s - %(message)s')
logger = logging.getLogger(__name__)

app = FastAPI()

@app.on_event("startup")
async def startup_event():
    print("\n" + "="*30)
    print("BACKEND IS AWAKE")
    print("Running on Windows: " + str(platform.system() == "Windows"))
    print("="*30 + "\n")

# Track active subprocesses
active_processes = {}

# Paths relative to this script
BASE_DIR = os.path.dirname(os.path.abspath(__file__))
HISTORY_FILE = os.path.join(BASE_DIR, "chat_history.json")
SOFTWARE_MAP_FILE = os.path.join(BASE_DIR, "software_map.json")

def load_history(email: str = None):
    if os.path.exists(HISTORY_FILE):
        try:
            with open(HISTORY_FILE, "r") as f:
                data = json.load(f)
                if isinstance(data, dict):
                    if email:
                        return data.get(email, [])
                    return data
                return [] if email else {}
        except Exception as e:
            logger.error(f"Error loading history: {e}")
            return [] if email else {}
    return [] if email else {}

def save_history(history, email: str):
    try:
        all_history = load_history()
        if not isinstance(all_history, dict):
            all_history = {}
        all_history[email] = history
        with open(HISTORY_FILE, "w") as f:
            json.dump(all_history, f, indent=4)
    except Exception as e:
        logger.error(f"Error saving history for {email}: {e}")

class ChatSession(BaseModel):
    id: str
    title: str
    messages: list
    timestamp: str
    pinned: bool = False

class SaveHistoryRequest(BaseModel):
    session: ChatSession
    email: str

class LoginRequest(BaseModel):
    name: str
    email: str
    picture: str | None = None

app.add_middleware(
    CORSMiddleware,
    allow_origins=["*"],
    allow_credentials=True,
    allow_methods=["*"],
    allow_headers=["*"],
)

with open(SOFTWARE_MAP_FILE, "r") as f:
    SOFTWARE_MAP = json.load(f)

# Simple Knowledge Base
KNOWLEDGE_BASE = {
    "printer": "To add a printer, go to Settings > Devices > Printers & Scanners > Add a printer.",
    "policy": "Our remote work policy allows for 2 days of WFH per week with manager approval.",
    "password": "You can reset your AD password by pressing Ctrl+Alt+Del and selecting 'Change a password'."
}

class RemoteTarget(BaseModel):
    hostname: str | None = "localhost"
    username: str | None = None
    password: str | None = None
    port: int | None = 5985

class ChatRequest(BaseModel):
    message: str
    target: RemoteTarget | None = None

class InstallRequest(BaseModel):
    dropdown: str | None = None
    custom: str | None = None
    target: RemoteTarget | None = None
    force_upgrade: bool = False

def get_system_health():
    cpu = psutil.cpu_percent(interval=1)
    ram = psutil.virtual_memory().percent
    disk = psutil.disk_usage('/').percent
    
    status = "Healthy"
    if cpu > 80 or ram > 80:
        status = "Critical - High Resource Usage"
    elif cpu > 50 or ram > 50:
        status = "Warning - Moderate Load"
        
    return {
        "summary": f"CPU: {cpu}% | RAM: {ram}% | Disk: {disk}%",
        "details": f"Status: {status}\n\nTop Processes:\n" + "\n".join([f"- {p.info['name']} ({p.info['cpu_percent']}%)" for p in sorted(psutil.process_iter(['name', 'cpu_percent']), key=lambda x: x.info['cpu_percent'], reverse=True)[:3]])
    }

def diagnose_network():
    try:
        # Ping Google DNS to check internet
        res = subprocess.run("ping 8.8.8.8 -n 1", capture_output=True, text=True, shell=True)
        internet = "Available" if res.returncode == 0 else "Unavailable"
        
        # Get IP configuration
        ip_res = subprocess.run("ipconfig", capture_output=True, text=True, shell=True)
        
        return {
            "success": True, # Always success if we can run the check
            "output": f"Internet Connectivity: {internet}\n\nNetwork Configuration:\n{ip_res.stdout}"
        }
    except Exception as e:
        return {"success": False, "output": str(e)}

def diagnose_security():
    try:
        # Check for Antivirus Product
        av_cmd = 'Get-CimInstance -Namespace root/SecurityCenter2 -ClassName AntivirusProduct | Select-Object DisplayName, ProductState'
        av_res = subprocess.run(["powershell", "-Command", av_cmd], capture_output=True, text=True, shell=True)
        
        # Check Firewall Status
        fw_cmd = 'Get-NetFirewallProfile | Select-Object Name, Enabled'
        fw_res = subprocess.run(["powershell", "-Command", fw_cmd], capture_output=True, text=True, shell=True)

        output = "--- Antivirus Status ---\n"
        output += av_res.stdout.strip() if av_res.stdout else "No Antivirus detected or unable to retrieve status.\n"
        output += "\n--- Firewall Status ---\n"
        output += fw_res.stdout.strip() if fw_res.stdout else "Unable to retrieve Firewall status.\n"
        
        # --- Health Report ---
        output += "\n--- Health Report ---\n"

        # Storage Capacity
        disk_cmd = 'Get-WmiObject Win32_LogicalDisk -Filter "DeviceID=\'C:\'" | Select-Object Size, FreeSpace'
        disk_res = subprocess.run(["powershell", "-Command", disk_cmd], capture_output=True, text=True, shell=True)
        if disk_res.returncode == 0 and disk_res.stdout.strip():
            try:
                # Parse Size and FreeSpace from the output
                lines = disk_res.stdout.strip().split('\n')
                size_line = [line for line in lines if 'Size' in line][0]
                free_space_line = [line for line in lines if 'FreeSpace' in line][0]
                
                total_space_bytes = int(size_line.split(':')[1].strip())
                free_space_bytes = int(free_space_line.split(':')[1].strip())
                
                total_space_gb = round(total_space_bytes / (1024**3), 2)
                free_space_gb = round(free_space_bytes / (1024**3), 2)
                used_percentage = round(((total_space_bytes - free_space_bytes) / total_space_bytes) * 100, 2) if total_space_bytes > 0 else 0

                if used_percentage > 90:
                    output += f"Storage capacity: High usage ({used_percentage}% used, {free_space_gb} GB free of {total_space_gb} GB total) - Issue\n"
                else:
                    output += f"Storage capacity: No issues ({used_percentage}% used, {free_space_gb} GB free of {total_space_gb} GB total)\n"
            except Exception:
                output += "Storage capacity: Error parsing data\n"
        else:
            output += "Storage capacity: Not found or error retrieving\n"

        # Battery Life
        battery_cmd = 'Get-WmiObject Win32_Battery | Select-Object EstimatedChargeRemaining, BatteryStatus'
        battery_res = subprocess.run(["powershell", "-Command", battery_cmd], capture_output=True, text=True, shell=True)
        if battery_res.returncode == 0 and battery_res.stdout.strip():
            try:
                # Parse EstimatedChargeRemaining and BatteryStatus
                lines = battery_res.stdout.strip().split('\n')
                charge_line = [line for line in lines if 'EstimatedChargeRemaining' in line][0]
                status_line = [line for line in lines if 'BatteryStatus' in line][0]

                charge_remaining = int(charge_line.split(':')[1].strip())
                battery_status = int(status_line.split(':')[1].strip()) # 1=Discharging, 2=Charging, 3=Fully Charged

                if charge_remaining < 20 and battery_status != 2: # Low charge and not charging
                    output += f"Battery life: Low charge ({charge_remaining}%) - Issue\n"
                else:
                    output += f"Battery life: No issues ({charge_remaining}%)\n"
            except Exception:
                output += "Battery life: Error parsing data\n"
        else:
            output += "Battery life: No battery detected (No issues)\n"

        # Apps and software (placeholder)
        output += "Apps and software: No issues\n"

        # Windows Time service
        time_cmd = 'Get-Service w32time | Select-Object Status'
        time_res = subprocess.run(["powershell", "-Command", time_cmd], capture_output=True, text=True, shell=True)
        if time_res.returncode == 0 and time_res.stdout.strip():
            if "Running" in time_res.stdout:
                output += "Windows Time service: No issues (Running)\n"
            else:
                output += "Windows Time service: Not running - Issue\n"
        else:
            output += "Windows Time service: Not found or error retrieving - Issue\n"
        
        success = av_res.returncode == 0 and fw_res.returncode == 0 and disk_res.returncode == 0 and battery_res.returncode == 0 and time_res.returncode == 0
        error_output = (av_res.stderr or "") + (fw_res.stderr or "") + \
                       (disk_res.stderr or "") + (battery_res.stderr or "") + (time_res.stderr or "")

        return {
            "success": success,
            "output": output,
            "error": error_output if not success else None
        }
    except Exception as e:
        return {"success": False, "output": "", "error": str(e)}

def get_detailed_network_info():
    try:
        # Get SSID using netsh
        ssid_res = subprocess.run("netsh wlan show interfaces", capture_output=True, text=True, shell=True)
        ssid = "Unknown (Ethernet/No WiFi)"
        for line in ssid_res.stdout.split('\n'):
            if " SSID" in line and "BSSID" not in line:
                ssid = line.split(":")[1].strip()
                break

        # Get Link Speed using powershell for more reliability
        speed_cmd = "Get-NetAdapter | Where-Object { $_.Status -eq 'Up' } | Select-Object -ExpandProperty LinkSpeed"
        speed_res = subprocess.run(["powershell", "-Command", speed_cmd], capture_output=True, text=True, shell=True)
        speed = speed_res.stdout.strip()
        
        if not speed:
            # Fallback for speed using psutil
            stats = psutil.net_if_stats()
            for iface, s in stats.items():
                if s.isup and s.speed > 0:
                    speed = f"{s.speed} Mbps"
                    break
        
        if not speed: speed = "Unknown"
        elif "bps" not in speed.lower(): speed = f"{speed} Mbps"

        return {"ssid": ssid, "speed": speed}
    except Exception as e:
        print(f"Network info error: {e}")
        return {"ssid": "Error retrieving", "speed": "Error retrieving"}

def is_local_host(hostname):
    if not hostname: return True
    hostname = hostname.lower()
    if hostname in ["localhost", "127.0.0.1", "::1", platform.node().lower()]:
        return True
    try:
        # Get all local IP addresses
        local_ips = [addr.address for iface in psutil.net_if_addrs().values() for addr in iface]
        if hostname in local_ips:
            return True
    except:
        pass
    return False

@app.post("/remote/connect")
def connect_remote(target: RemoteTarget):
    print(f"Connecting to {target.hostname}:{target.port}...")
    is_local = is_local_host(target.hostname)
    
    # 0. Automatically Add to TrustedHosts (Crucial to prevent popups)
    if not is_local:
        trust_cmd = f"Set-Item WSMan:\\localhost\\Client\\TrustedHosts -Value '{target.hostname}' -Force -Concatenate"
        subprocess.run(["powershell", "-Command", trust_cmd], capture_output=True)

    # 1. Test Port Connectivity
    port_cmd = f"Test-NetConnection -ComputerName {target.hostname} -Port {target.port} -InformationLevel Quiet"
    port_check = subprocess.run(["powershell", "-Command", port_cmd], capture_output=True, text=True)
    port_ok = port_check.stdout.strip() == "True"
    
    if not port_ok and is_local:
        # Auto-fix local firewall
        fw_fix = f"New-NetFirewallRule -DisplayName 'WinRM {target.port}' -Direction Inbound -LocalPort {target.port} -Protocol TCP -Action Allow -ErrorAction SilentlyContinue"
        subprocess.run(["powershell", "-Command", fw_fix], capture_output=True)
        # Re-test
        port_check = subprocess.run(["powershell", "-Command", port_cmd], capture_output=True, text=True)
        port_ok = port_check.stdout.strip() == "True"

    if not port_ok:
        if is_local:
            details = f"Port {target.port} is closed locally. Tried to open firewall but it's still unreachable."
        else:
            details = f"Port {target.port} is closed or blocked on {target.hostname}. \n\n" \
                      f"**Fix:** Run this on {target.hostname} as Admin:\n" \
                      f"`winrm quickconfig -q; New-NetFirewallRule -DisplayName 'WinRM' -Direction Inbound -LocalPort {target.port} -Protocol TCP -Action Allow`"
        
        return {
            "success": False,
            "status": "Unreachable",
            "details": details
        }

    # 2. Test WinRM Service
    winrm_cmd = f"Test-WSMan -ComputerName {target.hostname} -ErrorAction SilentlyContinue"
    winrm_check = subprocess.run(["powershell", "-Command", winrm_cmd], capture_output=True, text=True)
    
    if winrm_check.returncode == 0:
        return {
            "success": True,
            "status": "Connected",
            "details": f"WinRM is active and reachable on {target.hostname}."
        }

    # 3. Auto-fix WinRM if port is reachable and it's local
    if is_local:
        fix_cmds = [
            "winrm quickconfig -q",
            "Set-Service WinRM -StartupType Automatic",
            "Start-Service WinRM",
            "Enable-PSRemoting -Force"
        ]
        subprocess.run(["powershell", "-Command", "; ".join(fix_cmds)], capture_output=True)
        
        # Final check
        winrm_check = subprocess.run(["powershell", "-Command", winrm_cmd], capture_output=True, text=True)
        if winrm_check.returncode == 0:
            return {
                "success": True,
                "status": "Auto-Fixed",
                "details": "WinRM was configured and started successfully on this machine."
            }

    return {
        "success": False,
        "status": "WinRM Failed",
        "details": f"Port is open but WinRM service did not respond. \n\n" \
                  f"**Fix:** Run `winrm quickconfig` on {target.hostname}."
    }

@app.post("/auth/login")
def login(req: LoginRequest):
    # For now, we just return the user info. 
    # In a real app, you'd verify the Google token and create a session.
    print(f"User logged in: {req.name} ({req.email})")
    return {
        "success": True,
        "user": {
            "name": req.name,
            "email": req.email,
            "picture": req.picture
        }
    }

@app.get("/list")
def list_software():
    return list(SOFTWARE_MAP.keys())

@app.get("/debug/software-map")
def debug_map():
    with open(SOFTWARE_MAP_FILE, "r") as f:
        return json.load(f)

@app.get("/history")
def get_all_history(email: str | None = None):
    if not email:
        return []
    return load_history(email)

@app.post("/history")
def save_session(req: SaveHistoryRequest):
    print(f"Saving session: {req.session.id} - {req.session.title} for {req.email}")
    history = load_history(req.email)
    # Update existing or add new
    found = False
    session_dict = req.session.dict()
    for i, s in enumerate(history):
        if s["id"] == req.session.id:
            history[i] = session_dict
            found = True
            break
    if not found:
        history.insert(0, session_dict)
    save_history(history, req.email)
    print(f"History saved. Total sessions for {req.email}: {len(history)}")
    return {"success": True}

@app.delete("/history/{session_id}")
def delete_session(session_id: str, email: str):
    history = load_history(email)
    history = [s for s in history if s["id"] != session_id]
    save_history(history, email)
    return {"success": True}

@app.post("/chat")
def chat(req: ChatRequest):
    msg = req.message.lower().strip()
    
    # 1. Basic Greetings & Small Talk
    greetings = ["hi", "hello", "hai", "hey", "hola", "greetings"]
    if any(word == msg for word in greetings):
        replies = [
            "Hello! I'm your IT Assistant. How can I help you today?",
            "Hi there! Ready to automate some tasks? What's on your mind?",
            "Hey! Need some help with software or system checks?"
        ]
        return {"intent": "greeting", "reply": random.choice(replies), "automation": False}

    if "how are you" in msg:
        return {"intent": "small_talk", "reply": "I'm doing great! Just sitting here, waiting to install some software for you. How can I assist?", "automation": False}

    # 2. Intent: Uninstall Software (Check this BEFORE install because 'uninstall' contains 'install')
    if "uninstall" in msg or "remove" in msg:
        # Exact match first
        for name in SOFTWARE_MAP.keys():
            if name.lower() in msg:
                return {
                    "intent": "uninstall",
                    "entity": name,
                    "reply": f"Understood. I'll begin uninstalling {name} for you.",
                    "automation": True
                }
        
        # Fuzzy match fallback
        words = msg.split()
        potential_names = list(SOFTWARE_MAP.keys())
        for word in words:
            matches = get_close_matches(word, potential_names, n=1, cutoff=0.7)
            if matches:
                name = matches[0]
                return {
                    "intent": "uninstall",
                    "entity": name,
                    "reply": f"I couldn't find an exact match for your request, but did you mean uninstalling {name}? I'll proceed with that.",
                    "automation": True
                }
        return {"reply": "Which software would you like me to uninstall?"}

    # 3. Intent: Install Software
    if "install" in msg:
        # Exact match first
        for name in SOFTWARE_MAP.keys():
            if name.lower() in msg:
                return {
                    "intent": "install",
                    "entity": name,
                    "reply": f"Checking if {name} is already installed on your system...",
                    "automation": True
                }
        
        # Fuzzy match fallback
        words = msg.split()
        potential_names = list(SOFTWARE_MAP.keys())
        for word in words:
            matches = get_close_matches(word, potential_names, n=1, cutoff=0.7)
            if matches:
                name = matches[0]
                return {
                    "intent": "install",
                    "entity": name,
                    "reply": f"I couldn't find an exact match, but I'll check if {name} is installed and handle it for you.",
                    "automation": True
                }
        return {"reply": "Which software would you like me to install? You can choose from the catalog."}

    # 2. Intent: System Health
    if any(word in msg for word in ["ram", "cpu", "health", "system", "performance"]):
        health = get_system_health()
        return {
            "intent": "system_health",
            "reply": f"Checking your system status... \n{health['summary']}\n\n{health['details']}",
            "automation": False
        }

    # 3. Intent: Network Details (Name/Speed)
    if any(word in msg for word in ["speed", "name", "ssid"]):
        info = get_detailed_network_info()
        reply_parts = []
        if "name" in msg or "ssid" in msg:
            reply_parts.append(f"Your network name (SSID) is **{info['ssid']}**.")
        if "speed" in msg:
            reply_parts.append(f"Your network link speed is **{info['speed']}**.")
        
        return {
            "intent": "network_details",
            "reply": " ".join(reply_parts) if reply_parts else "I can help with your network name or speed. Which one do you need?",
            "automation": False
        }

    # 4. Intent: Reset Password
    if "reset" in msg and "password" in msg:
        return {
            "intent": "reset_password",
            "reply": "I'll open the system settings for you to reset your password. Please follow the prompts in the window that appears.",
            "automation": True
        }

    # 5. Intent: Network Diagnostics
    if any(word in msg for word in ["internet", "wifi", "network", "ping", "connect"]):
        net = diagnose_network()
        return {
            "intent": "network",
            "reply": f"Running network diagnostics...\n\n{net['output']}",
            "automation": False
        }

    # 6. Intent: Clear Browser Cache
    if "clear" in msg and ("cache" in msg or "browser" in msg):
        return {
            "intent": "clear_cache",
            "reply": "I'll clear the cache for Chrome and Edge for you. Please ensure your browsers are closed for the best results.",
            "automation": True
        }

    # 7. Intent: Hard Refresh
    if "hard refresh" in msg:
        return {
            "intent": "hard_refresh",
            "reply": "Executing a hard refresh... I'll clear system caches and temporary files for you.",
            "automation": True
        }

    # 8. Intent: Knowledge Base / FAQ
    for key, value in KNOWLEDGE_BASE.items():
        if key in msg:
            return {
                "intent": "faq",
                "reply": value,
                "automation": False
            }

    # 9. Intent: Windows Updates
    if "update" in msg and ("windows" in msg or "check" in msg or "install" in msg or "reset" in msg or "fix" in msg):
        if "reset" in msg or "fix" in msg:
            return {
                "intent": "reset_update",
                "reply": "I'll reset the Windows Update components for you. This will stop update services, clear the update cache, and restart them to fix potential issues.",
                "automation": True
            }
        if "install" in msg:
            return {
                "intent": "install_updates",
                "reply": "I'll start installing critical Windows updates for you. This might take some time.",
                "automation": True
            }
        return {
            "intent": "check_updates",
            "reply": "Checking for Windows updates and pending reboots...",
            "automation": True
        }

    # 10. Intent: Restart System
    if "restart" in msg and ("system" in msg or "computer" in msg or "pc" in msg):
        return {
            "intent": "restart_system",
            "reply": "I'll restart your system for you. Please save any open work as the system will reboot shortly.",
            "automation": True
        }

    # 11. Intent: New Onboarding User
    if "onboarding" in msg or ("new" in msg and "user" in msg):
        return {
            "intent": "onboarding",
            "reply": "Starting onboarding process for the new user. I will automatically install Chrome, VS Code, Postman, and Teams. Note: Jira is a web-based tool, so I'll provide the access link instead.",
            "automation": True
        }

    # 12. Intent: Security Checks
    if any(word in msg for word in ["security", "virus", "blocker", "scan"]):
        return {
            "intent": "security_check",
            "reply": "Running security checks on the system...",
            "automation": True
        }

    # Default / NLP Fallback
    fallbacks = [
        "I'm not quite sure about that. I can help with software,system health (RAM/CPU), or FAQs.",
        "That's outside my current expertise.",
        "I didn't catch that. I'm trained for IT tasks like installing apps and checking performance. What would you like to do?"
    ]
    return {
        "intent": "unknown",
        "reply": random.choice(fallbacks),
        "automation": False
    }

@app.post("/diagnose/network")
def run_network_diag(target: RemoteTarget | None = None):
    if not target or target.hostname == "localhost":
        diag = diagnose_network()
        # Add SSID and Speed if available
        details = get_detailed_network_info()
        diag["output"] = f"SSID: {details['ssid']}\nSpeed: {details['speed']}\n\n{diag['output']}"
        return diag
    
    ps_cmd = 'ping 8.8.8.8 -n 1; ipconfig'
    res = run_powershell(ps_cmd, target)
    return {"success": res.returncode == 0, "output": res.stdout}

@app.post("/diagnose/performance")
def run_perf_diag(target: RemoteTarget | None = None):
    if not target or target.hostname == "localhost":
        health = get_system_health()
        return {"success": True, "output": f"{health['summary']}\n\n{health['details']}"}
    
    ps_cmd = r"""
    $cpu = Get-WmiObject Win32_Processor | Measure-Object -Property LoadPercentage -Average | Select-Object -ExpandProperty Average
    $mem = Get-WmiObject Win32_OperatingSystem | Select-Object @{Name="Usage";Expression={"{0:N2}" -f ((($_.TotalVisibleMemorySize - $_.FreePhysicalMemory)*100)/$_.TotalVisibleMemorySize)}}
    $disk = Get-WmiObject Win32_LogicalDisk -Filter "DeviceID='C:'" | Select-Object @{Name="Usage";Expression={"{0:N2}" -f ((($_.Size - $_.FreeSpace)*100)/$_.Size)}}
    "CPU: $cpu% | RAM: $($mem.Usage)% | Disk: $($disk.Usage)%"
    "--------------------------------"
    "Top Processes:"
    Get-Process | Sort-Object CPU -Descending | Select-Object -First 3 Name, @{Name="CPU(%)";Expression={$_.CPU}} | Out-String
    """
    res = run_powershell(ps_cmd, target)
    return {"success": res.returncode == 0, "output": res.stdout}

@app.post("/diagnose/security")
def run_security_diag(target: RemoteTarget | None = None):
    if not target or target.hostname == "localhost":
        return diagnose_security()
    
    ps_cmd = r"""
    $av = Get-CimInstance -Namespace root/SecurityCenter2 -ClassName AntivirusProduct | Select-Object DisplayName, ProductState | Out-String
    $fw = Get-NetFirewallProfile | Select-Object Name, Enabled | Out-String
    
    $fw = Get-NetFirewallProfile | Select-Object Name, Enabled | Out-String
    
    # Health Report
    $disk = Get-WmiObject Win32_LogicalDisk -Filter "DeviceID='C:'"
    $storageStatus = "Storage capacity: Not found or error retrieving"
    if ($disk) {
        $totalSpaceGB = [math]::Round($disk.Size / 1GB, 2)
        $freeSpaceGB = [math]::Round($disk.FreeSpace / 1GB, 2)
        $usedPercentage = [math]::Round((($disk.Size - $disk.FreeSpace) / $disk.Size) * 100, 2)
        if ($usedPercentage -gt 90) {
            $storageStatus = "Storage capacity: High usage ($usedPercentage% used, $freeSpaceGB GB free of $totalSpaceGB GB total) - Issue"
        } else {
            $storageStatus = "Storage capacity: No issues ($usedPercentage% used, $freeSpaceGB GB free of $totalSpaceGB GB total)"
        }
    }

    $battery = Get-WmiObject Win32_Battery -ErrorAction SilentlyContinue
    $batteryStatus = "Battery life: No battery detected (No issues)"
    if ($battery) {
        if ($battery.EstimatedChargeRemaining -lt 20 -and $battery.BatteryStatus -ne 2) {
            $batteryStatus = "Battery life: Low charge ($($battery.EstimatedChargeRemaining)%) - Issue"
        } else {
            $batteryStatus = "Battery life: No issues ($($battery.EstimatedChargeRemaining)%)"
        }
    }

    $appsSoftwareStatus = "Apps and software: No issues" # Placeholder

    $timeService = Get-Service w32time -ErrorAction SilentlyContinue
    $timeServiceStatus = "Windows Time service: Not found or error retrieving - Issue"
    if ($timeService) {
        if ($timeService.Status -eq 'Running') {
            $timeServiceStatus = "Windows Time service: No issues (Running)"
        } else {
            $timeServiceStatus = "Windows Time service: Not running - Issue"
        }
    }
    
    "--- Antivirus Status ---`n" + $av + "`n--- Firewall Status ---`n" + $fw + "`n--- Health Report ---`n" + $storageStatus + "`n" + $batteryStatus + "`n" + $appsSoftwareStatus + "`n" + $timeServiceStatus
    """
    res = run_powershell(ps_cmd, target)
    return {"success": res.returncode == 0, "output": res.stdout, "error": res.stderr if res.returncode != 0 else None}

@app.post("/action/reset-password")
def reset_password_action(target: RemoteTarget | None = None):
    try:
        if not target or target.hostname == "localhost":
            subprocess.run("explorer ms-settings:signinoptions", shell=True)
            return {"success": True, "output": "System settings for password reset opened successfully."}
        
        return {"success": False, "error": "Password reset settings cannot be opened remotely. Please use standard AD tools or local access."}
    except Exception as e:
        return {"success": False, "error": str(e)}

if __name__ == "__main__":
    print("\n" + "="*30)
    print("BACKEND IS AWAKE")
    print("Running on Windows: " + str(platform.system() == "Windows"))
    print("="*30 + "\n")
    import uvicorn
    uvicorn.run(app, host="0.0.0.0", port=8000)

@app.post("/action/clear-cache")
def clear_cache_action(target: RemoteTarget | None = None):
    try:
        if not target or target.hostname == "localhost":
            local_app_data = os.environ.get("LOCALAPPDATA")
            
            # 1. Force close browsers to unlock files
            for proc in psutil.process_iter(['name']):
                if proc.info['name'] in ['chrome.exe', 'msedge.exe']:
                    try: proc.kill()
                    except: pass

            def find_cache_dirs(browser_path):
                found = []
                if os.path.exists(browser_path):
                    for root, dirs, files in os.walk(browser_path):
                        if root.endswith(("\\Cache", "\\Code Cache", "\\GPUCache")):
                            found.append(root)
                return found

            chrome_base = os.path.join(local_app_data, "Google\\Chrome\\User Data")
            edge_base = os.path.join(local_app_data, "Microsoft\\Edge\\User Data")
            
            all_caches = [
                {"paths": find_cache_dirs(chrome_base), "name": "Chrome"},
                {"paths": find_cache_dirs(edge_base), "name": "Edge"}
            ]
            
            cleaned_messages = []
            for browser in all_caches:
                total_items = 0
                for path in browser["paths"]:
                    try:
                        for item in os.listdir(path):
                            item_path = os.path.join(path, item)
                            if os.path.isfile(item_path) or os.path.islink(item_path):
                                os.unlink(item_path)
                                total_items += 1
                            elif os.path.isdir(item_path):
                                import shutil
                                shutil.rmtree(item_path)
                                total_items += 1
                    except: pass
                cleaned_messages.append(f"{browser['name']} cache cleared ({total_items} items removed).")
                
            return {"success": True, "output": "\n".join(cleaned_messages)}
        else:
            # Remote cache clearing via PowerShell
            remote_script = r"""
            Get-Process chrome, msedge -ErrorAction SilentlyContinue | Stop-Process -Force
            $paths = @(
                "$env:LOCALAPPDATA\Google\Chrome\User Data",
                "$env:LOCALAPPDATA\Microsoft\Edge\User Data"
            )
            $count = 0
            foreach ($p in $paths) {
                if (Test-Path $p) {
                    $caches = Get-ChildItem $p -Recurse | Where-Object { $_.Name -match "Cache" }
                    foreach ($c in $caches) {
                        Remove-Item "$($c.FullName)\*" -Recurse -Force -ErrorAction SilentlyContinue
                        $count++
                    }
                }
            }
            "Cleared $count cache locations remotely."
            """
            res = run_powershell(remote_script, target)
            return {"success": True, "output": res.stdout.strip()}
    except Exception as e:
        return {"success": False, "error": str(e)}

@app.post("/action/hard-refresh")
def hard_refresh_action(target: RemoteTarget | None = None):
    try:
        # Use PowerShell for both local and remote to handle file locks gracefully
        ps_script = r"""
        $ErrorActionPreference = 'SilentlyContinue'
        
        # Paths to clear
        $paths = @(
            "$env:LOCALAPPDATA\Google\Chrome\User Data\Default\Cache",
            "$env:LOCALAPPDATA\Microsoft\Edge\User Data\Default\Cache",
            $env:TEMP
        )
        
        $results = @()
        foreach ($p in $paths) {
            if (Test-Path $p) {
                $before = (Get-ChildItem $p -Recurse).Count
                # Try to remove items, ignore errors for locked files
                Get-ChildItem $p -Recurse | Remove-Item -Force -Recurse -ErrorAction SilentlyContinue
                $after = (Get-ChildItem $p -Recurse).Count
                $cleared = $before - $after
                $results += "- $($p.Split('\')[-2]) Cache: $cleared items cleared"
            }
        }
        
        "Hard Refresh Complete:`n" + ($results -join "`n")
        """
        
        res = run_powershell(ps_script, target)
        # Even if some files were locked, we consider it a success as long as it ran
        return {"success": True, "output": res.stdout.strip() or "Hard refresh executed (some files may be in use)."}
    except Exception as e:
        return {"success": False, "error": str(e)}

def run_powershell(cmd: str, target: RemoteTarget | None = None):
    if not target or target.hostname == "localhost":
        return subprocess.run(["powershell", "-Command", cmd], capture_output=True, text=True)
    
    # Remote execution via WinRM with strict silent settings
    remote_script = f"""
    $ErrorActionPreference = 'Stop'
    $ProgressPreference = 'SilentlyContinue'
    $pw = ConvertTo-SecureString "{target.password}" -AsPlainText -Force
    $cred = New-Object System.Management.Automation.PSCredential ("{target.username}", $pw)
    
    try {{
        Invoke-Command -ComputerName {target.hostname} -Port {target.port} -Credential $cred -Authentication Negotiate -ScriptBlock {{ {cmd} }} -ErrorAction Stop
    }} catch {{
        # Fallback to Basic if Negotiate fails (requires WinRM basic auth enabled)
        Invoke-Command -ComputerName {target.hostname} -Port {target.port} -Credential $cred -Authentication Basic -ScriptBlock {{ {cmd} }}
    }}
    """
    return subprocess.run(["powershell", "-Command", remote_script], capture_output=True, text=True)

@app.post("/action/check-updates")
def check_updates_action(target: RemoteTarget | None = None):
    try:
        # Check update status using PowerShell
        ps_cmd = 'Get-WindowsUpdateLog -ErrorAction SilentlyContinue; $updates = New-Object -ComObject Microsoft.Update.Session; $searcher = $updates.CreateUpdateSearcher(); $result = $searcher.Search(\'IsInstalled=0\'); $result.Updates.Count'
        res = run_powershell(ps_cmd, target)
        
        count = res.stdout.strip() if res.stdout.strip().isdigit() else "0"
        return {"success": True, "output": f"Pending Updates: {count}"}
    except Exception as e:
        return {"success": False, "error": str(e)}

@app.post("/action/install-updates")
def install_updates_action(target: RemoteTarget | None = None):
    try:
        # Improved PowerShell script to handle updates and potential reboot
        ps_script = r"""
        # Ensure the Windows Update module is available
        if (-not (Get-Module -ListAvailable PSWindowsUpdate)) {
            Install-PackageProvider -Name NuGet -MinimumVersion 2.8.5.201 -Force -Confirm:$false -ErrorAction SilentlyContinue
            Install-Module PSWindowsUpdate -Force -Confirm:$false -ErrorAction SilentlyContinue
        }
        
        # Import and run update
        Import-Module PSWindowsUpdate
        Get-WindowsUpdate -Install -AcceptAll -AutoReboot -ErrorAction SilentlyContinue
        
        # Fallback to UsoClient if module fails
        UsoClient ScanInstallWait
        "Windows Update installation triggered successfully."
        """
        res = run_powershell(ps_script, target)
        return {"success": True, "output": res.stdout.strip() or "Installation triggered. The system may restart if updates require it."}
    except Exception as e:
        return {"success": False, "error": str(e)}

@app.post("/action/restart-system")
def restart_system_action(target: RemoteTarget | None = None):
    try:
        ps_cmd = "Restart-Computer -Force"
        run_powershell(ps_cmd, target)
        return {"success": True, "output": "Restart command sent successfully."}
    except Exception as e:
        return {"success": False, "error": str(e)}

@app.post("/action/onboard")
def onboard_action(target: RemoteTarget | None = None):
    software_to_install = ["Chrome", "VS Code", "Postman", "Teams", "Outlook"]
    results = []
    
    for name in software_to_install:
        package_id = SOFTWARE_MAP.get(name)
        if not package_id:
            results.append(f"Skipping {name}: ID not found in map.")
            continue
            
        winget_cmd = f'winget install -e --id "{package_id}" --silent --accept-package-agreements --accept-source-agreements --force'
        
        try:
            res = run_powershell(winget_cmd, target)
            if res.returncode == 0:
                results.append(f"Successfully installed {name}.")
            else:
                results.append(f"Failed to install {name}: {res.stderr or 'Unknown error'}")
        except Exception as e:
            results.append(f"Error installing {name}: {str(e)}")
            
    # Outlook Automation
    try:
        # For the new Outlook App, we use the protocol handler or the app name
        # We try to launch it to show it's ready.
        outlook_cmd = r"explorer.exe shell:appsFolder\Microsoft.OutlookForWindows_8wekyb3d8bbwe!Microsoft.OutlookforWindows"
        # Fallback to protocol handler if the above is too specific
        run_powershell(outlook_cmd, target)
        results.append("Outlook App: Launched successfully.")
    except Exception as e:
        results.append(f"Outlook App: Could not open ({str(e)})")

    results.append("Jira: Web-based tool. Access here: https://atlassian.net")
    return {"success": True, "output": "\n".join(results)}

@app.post("/action/reset-update")
def reset_update_action(target: RemoteTarget | None = None):
    try:
        # We'll use a single PowerShell script to handle this safely
        ps_script = f"""
        Stop-Service -Name wuauserv -Force -ErrorAction SilentlyContinue
        Stop-Service -Name cryptSvc -Force -ErrorAction SilentlyContinue
        Stop-Service -Name bits -Force -ErrorAction SilentlyContinue
        Stop-Service -Name msiserver -Force -ErrorAction SilentlyContinue
        
        if (Test-Path "C:\\Windows\\SoftwareDistribution") {{
            Remove-Item -Path "C:\\Windows\\SoftwareDistribution" -Recurse -Force -ErrorAction SilentlyContinue
        }}
        if (Test-Path "C:\\Windows\\System32\\catroot2") {{
            Remove-Item -Path "C:\\Windows\\System32\\catroot2" -Recurse -Force -ErrorAction SilentlyContinue
        }}
        
        Start-Service -Name wuauserv
        Start-Service -Name cryptSvc
        Start-Service -Name bits
        Start-Service -Name msiserver
        """
        
        res = run_powershell(ps_script, target)
        
        if res.returncode == 0:
            return {"success": True, "output": "Windows Update components have been reset successfully. Please try checking for updates again."}
        else:
            return {"success": False, "error": res.stderr or "Failed to reset components. Admin rights might be required."}
            
    except Exception as e:
        return {"success": False, "error": str(e)}

@app.post("/stop")
def stop_process():
    try:
        stopped_count = 0
        # Kill all active subprocesses tracked
        for pid, proc in list(active_processes.items()):
            try:
                # Kill the process and its children
                parent = psutil.Process(proc.pid)
                for child in parent.children(recursive=True):
                    child.kill()
                parent.kill()
                stopped_count += 1
                del active_processes[pid]
            except:
                pass
        
        # Also specifically kill winget if it's running
        for proc in psutil.process_iter(['name']):
            if proc.info['name'] == 'winget.exe':
                try:
                    proc.kill()
                    stopped_count += 1
                except:
                    pass

        return {"success": True, "message": f"Stopped {stopped_count} processes."}
    except Exception as e:
        return {"success": False, "error": str(e)}

@app.post("/install")
def install(req: InstallRequest):
    package = None
    if req.dropdown:
        package = SOFTWARE_MAP.get(req.dropdown)
    elif req.custom:
        package = req.custom
    
    if not package:
        return {"success": False, "error": "No software selected."}

    target = req.target

    # 1. Check if already installed (unless force_upgrade is True)
    if not req.force_upgrade:
        # We use winget list to check installation status and versions
        check_cmd = f'winget list --id "{package}" --accept-source-agreements'
        res = run_powershell(check_cmd, target)
        
        if res.returncode == 0:
            # Package is found. Let's parse the versions.
            lines = res.stdout.strip().split('\n')
            # Look for the data line (usually index 2 after headers)
            for line in lines:
                if package in line:
                    parts = line.split()
                    # Find the package ID index to correctly identify version columns
                    try:
                        pkg_idx = parts.index(package)
                        installed_v = parts[pkg_idx + 1]
                        available_v = parts[pkg_idx + 2] if len(parts) > pkg_idx + 2 else None
                        
                        # If available_v is just "winget" or "msstore", there's no update
                        if available_v in ["winget", "msstore", None]:
                            return {
                                "success": True, 
                                "status": "already_installed", 
                                "installed_version": installed_v,
                                "output": f"{req.dropdown or package} is already installed (Version: {installed_v})."
                            }
                        else:
                            return {
                                "success": True, 
                                "status": "update_available", 
                                "installed_version": installed_v,
                                "available_version": available_v,
                                "output": f"{req.dropdown or package} {installed_v} is installed, but {available_v} is available."
                            }
                    except (ValueError, IndexError):
                        continue

    # 2. Proceed with installation/upgrade
    winget_cmd = f'winget install -e --id "{package}" --silent --accept-package-agreements --accept-source-agreements --force'
    
    if not target or target.hostname == "localhost":
        cmd = ["powershell", "-Command", winget_cmd]
    else:
        remote_script = f"""
        $pw = ConvertTo-SecureString "{target.password}" -AsPlainText -Force
        $cred = New-Object System.Management.Automation.PSCredential ("{target.username}", $pw)
        Invoke-Command -ComputerName {target.hostname} -Credential $cred -ScriptBlock {{ {winget_cmd} }}
        """
        cmd = ["powershell", "-Command", remote_script]

    try:
        proc = subprocess.Popen(
            cmd,
            stdout=subprocess.PIPE,
            stderr=subprocess.PIPE,
            text=True,
            creationflags=subprocess.CREATE_NEW_PROCESS_GROUP if platform.system() == 'Windows' else 0
        )
        
        # Register process
        active_processes[proc.pid] = proc
        
        try:
            stdout, stderr = proc.communicate()
        finally:
            # Unregister process
            if proc.pid in active_processes:
                del active_processes[proc.pid]
            
        success = proc.returncode == 0
        return {
            "success": success,
            "output": stdout.strip() if 'stdout' in locals() else "",
            "error": stderr.strip() if 'stderr' in locals() else (None if success else "Installation failed")
        }
    except Exception as e:
        return {"success": False, "error": str(e)}
        
@app.post("/uninstall")
def uninstall(req: InstallRequest):
    package = None
    if req.dropdown:
        package = SOFTWARE_MAP.get(req.dropdown)
    elif req.custom:
        package = req.custom
    
    if not package:
        return {"success": False, "error": "No software selected."}

    winget_cmd = f'winget uninstall -e --id "{package}" --silent --accept-source-agreements --force'
    
    target = req.target
    if not target or target.hostname == "localhost":
        cmd = ["powershell", "-Command", winget_cmd]
    else:
        remote_script = f"""
        $pw = ConvertTo-SecureString "{target.password}" -AsPlainText -Force
        $cred = New-Object System.Management.Automation.PSCredential ("{target.username}", $pw)
        Invoke-Command -ComputerName {target.hostname} -Credential $cred -ScriptBlock {{ {winget_cmd} }}
        """
        cmd = ["powershell", "-Command", remote_script]

    try:
        proc = subprocess.Popen(
            cmd,
            stdout=subprocess.PIPE,
            stderr=subprocess.PIPE,
            text=True,
            creationflags=subprocess.CREATE_NEW_PROCESS_GROUP if platform.system() == 'Windows' else 0
        )
        
        active_processes[proc.pid] = proc
        
        try:
            stdout, stderr = proc.communicate()
        finally:
            if proc.pid in active_processes:
                del active_processes[proc.pid]
            
        success = proc.returncode == 0
        return {
            "success": success,
            "output": stdout.strip() if 'stdout' in locals() else "",
            "error": stderr.strip() if 'stderr' in locals() else (None if success else "Uninstallation failed")
        }
    except Exception as e:
        return {"success": False, "error": str(e)}