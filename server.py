import socket
import threading
import json
import os
import hashlib
import secrets
import time
import base64
import rsa

HOST = "0.0.0.0"
PORT = 12345
USERS_DB = "users.db"  # JSON: username -> {salt, hash}
HISTORY_DIR = "history"

if not os.path.exists(HISTORY_DIR):
    os.makedirs(HISTORY_DIR)

# ====== IN-MEMORY STRUCTURES ======
clients_lock = threading.Lock()
clients = {}   # username -> (conn, addr, file_obj)

rooms_lock = threading.Lock()
rooms = {}     # roomname -> set(usernames)

# NEW: Public keys storage untuk RSA encryption
public_keys_lock = threading.Lock()
user_public_keys = {}  # username -> base64_encoded_public_key_string

# ====== PERSISTENT STORAGE ======
def load_users():
    if not os.path.exists(USERS_DB):
        return {}
    try:
        with open(USERS_DB, "r", encoding="utf-8") as f:
            return json.load(f)
    except Exception:
        return {}

def save_users(db):
    with open(USERS_DB, "w", encoding="utf-8") as f:
        json.dump(db, f, indent=2)

users = load_users()

# ====== SECURITY FUNCTIONS ======
def hash_password(password, salt):
    return hashlib.sha256((salt + password).encode("utf-8")).hexdigest()

def safe_send_raw(conn, obj):
    try:
        s = json.dumps(obj, ensure_ascii=False) + "\n"
        conn.sendall(s.encode("utf-8"))
    except:
        pass

def room_safe_name(room):
    return room.replace(":", "_").replace("/", "_").replace("\\", "_")

def history_path(room):
    return os.path.join(HISTORY_DIR, f"{room_safe_name(room)}.json")

def append_history(room, msgobj):
    path = history_path(room)
    try:
        if os.path.exists(path):
            with open(path, "r", encoding="utf-8") as f:
                arr = json.load(f)
        else:
            arr = []
        arr.append(msgobj)
        with open(path, "w", encoding="utf-8") as f:
            json.dump(arr, f, ensure_ascii=False, indent=2)
    except Exception as e:
        print("Error saving history:", e)

def load_history(room, limit=200):
    path = history_path(room)
    if not os.path.exists(path):
        return []
    try:
        with open(path, "r", encoding="utf-8") as f:
            arr = json.load(f)
        return arr[-limit:]
    except Exception:
        return []

def broadcast_to_room(room, payload):
    with rooms_lock:
        members = set(rooms.get(room, set()))
    with clients_lock:
        for u in list(members):
            tup = clients.get(u)
            if tup:
                conn = tup[0]
                safe_send_raw(conn, payload)

def send_user_list_to_all():
    with clients_lock:
        userlist = list(clients.keys())
        for u, (conn, addr, f) in list(clients.items()):
            safe_send_raw(conn, {"type":"USERS", "users": userlist})

# ====== CLIENT HANDLER ======
def handle_client(conn, addr):
    f = conn.makefile("r", encoding="utf-8", newline="\n")
    username = None
    try:
        while True:
            line = f.readline()
            if not line:
                break
            try:
                msg = json.loads(line)
            except Exception:
                safe_send_raw(conn, {"type":"ERROR", "msg":"bad_json"})
                continue

            typ = msg.get("type")
            
            # ====== AUTHENTICATION ======
            if typ == "REGISTER":
                req_user = msg.get("username","").strip()
                req_pw = msg.get("password","")
                if not req_user or not req_pw:
                    safe_send_raw(conn, {"type":"REGISTER", "ok":False, "reason":"empty"})
                    continue
                if req_user in users:
                    safe_send_raw(conn, {"type":"REGISTER", "ok":False, "reason":"username_taken"})
                    continue
                salt = secrets.token_hex(8)
                pw_hash = hash_password(req_pw, salt)
                users[req_user] = {"salt":salt, "hash":pw_hash}
                save_users(users)
                safe_send_raw(conn, {"type":"REGISTER", "ok":True})
                print(f"[REGISTER] {req_user}")
                continue

            if typ == "LOGIN":
                req_user = msg.get("username","").strip()
                req_pw = msg.get("password","")
                if not req_user or not req_pw:
                    safe_send_raw(conn, {"type":"LOGIN", "ok":False, "reason":"empty"})
                    continue
                entry = users.get(req_user)
                if not entry:
                    safe_send_raw(conn, {"type":"LOGIN", "ok":False, "reason":"no_user"})
                    continue
                calc = hash_password(req_pw, entry["salt"])
                if calc != entry["hash"]:
                    safe_send_raw(conn, {"type":"LOGIN", "ok":False, "reason":"bad_credentials"})
                    continue
                with clients_lock:
                    if req_user in clients:
                        safe_send_raw(conn, {"type":"LOGIN", "ok":False, "reason":"already_connected"})
                        continue
                    username = req_user
                    clients[username] = (conn, addr, f)
                
                safe_send_raw(conn, {"type":"LOGIN", "ok":True, "msg":"welcome"})
                print(f"[LOGIN] {username} from {addr}")
                send_user_list_to_all()
                
                # Get user's rooms (private chats and groups)
                my_rooms = [r for r,m in rooms.items() if username in m]
                safe_send_raw(conn, {"type":"ROOMS", "rooms": my_rooms})
                continue

            if username is None:
                safe_send_raw(conn, {"type":"ERROR", "msg":"not_logged_in"})
                continue

            # ====== ENCRYPTION KEY MANAGEMENT ======
            if typ == "SET_PUBLIC_KEY":
                pub_key_str = msg.get("public_key")
                if pub_key_str and username:
                    with public_keys_lock:
                        user_public_keys[username] = pub_key_str
                    safe_send_raw(conn, {"type":"SET_PUBLIC_KEY", "ok":True})
                    print(f"[PUBLIC KEY SET] {username}")
                continue

            if typ == "GET_PUBLIC_KEY":
                target_user = msg.get("username")
                with public_keys_lock:
                    pub_key = user_public_keys.get(target_user)
                if pub_key:
                    safe_send_raw(conn, {"type":"PUBLIC_KEY", "username":target_user, "public_key":pub_key})
                else:
                    safe_send_raw(conn, {"type":"ERROR", "msg":"public_key_not_found"})
                continue

            # ====== CHAT MANAGEMENT ======
            if typ == "CREATE_GROUP":
                room = msg.get("room")
                members = set(msg.get("members", []))
                if not room or not members:
                    safe_send_raw(conn, {"type":"CREATE_GROUP", "ok":False, "reason":"bad_args"})
                    continue
                members.add(username)
                with rooms_lock:
                    rooms[room] = set(members)
                # notify members online
                with clients_lock:
                    for m in members:
                        tup = clients.get(m)
                        if tup:
                            safe_send_raw(tup[0], {"type":"ROOM_ADDED", "room": room})
                safe_send_raw(conn, {"type":"CREATE_GROUP", "ok":True})
                print(f"[ROOM CREATE] {room} by {username} -> {members}")
                continue

            if typ == "JOIN_PRIVATE":
                other = msg.get("other","").strip()
                if not other:
                    safe_send_raw(conn, {"type":"JOIN_PRIVATE","ok":False})
                    continue
                
                # Check if other user exists
                if other not in users:
                    safe_send_raw(conn, {"type":"JOIN_PRIVATE","ok":False, "reason":"user_not_found"})
                    continue
                
                # Create consistent room name for private chat
                pair = sorted([username, other])
                roomname = f"private:{pair[0]}:{pair[1]}"
                
                with rooms_lock:
                    # Create room if it doesn't exist
                    if roomname not in rooms:
                        rooms[roomname] = set(pair)
                    else:
                        # Add users to existing room if not already members
                        rooms[roomname].update(pair)
                
                # Notify both users about the room
                with clients_lock:
                    for p in pair:
                        tup = clients.get(p)
                        if tup:
                            safe_send_raw(tup[0], {"type":"ROOM_ADDED", "room": roomname})
                
                safe_send_raw(conn, {"type":"JOIN_PRIVATE","ok":True, "room":roomname})
                continue

            if typ == "SEND":
                room = msg.get("room")
                message = msg.get("message","")
                msg_id = msg.get("msg_id") or secrets.token_hex(8)
                encrypted = msg.get("encrypted", False)
                encrypted_data = msg.get("encrypted_data")
                
                with rooms_lock:
                    members = rooms.get(room)
                if not members or username not in members:
                    safe_send_raw(conn, {"type":"ERROR", "msg":"not_in_room"})
                    continue
                    
                timestamp = int(time.time())
                msgobj = {
                    "sender": username, 
                    "message": message, 
                    "timestamp": timestamp, 
                    "msg_id": msg_id,
                    "encrypted": encrypted,
                    "encrypted_data": encrypted_data
                }
                
                # append history (menyimpan encrypted message jika ada)
                append_history(room, msgobj)
                
                # broadcast to room members
                payload = {
                    "type":"MSG", 
                    "room":room, 
                    "sender":username, 
                    "message":message, 
                    "timestamp": timestamp, 
                    "msg_id": msg_id,
                    "encrypted": encrypted,
                    "encrypted_data": encrypted_data
                }
                broadcast_to_room(room, payload)
                continue

            # ====== ROOM MANAGEMENT ======
            if typ == "LIST_ROOMS":
                my_rooms = [r for r,m in rooms.items() if username in m]
                safe_send_raw(conn, {"type":"ROOMS", "rooms": my_rooms})
                continue

            if typ == "LIST_USERS":
                with clients_lock:
                    userlist = list(clients.keys())
                safe_send_raw(conn, {"type":"USERS", "users": userlist})
                continue

            if typ == "LIST_HISTORY":
                room = msg.get("room")
                hist = load_history(room)
                safe_send_raw(conn, {"type":"HISTORY", "room": room, "history": hist})
                continue

            if typ == "LEAVE_ROOM":
                room = msg.get("room")
                # Prevent leaving private chats
                if room.startswith("private:"):
                    safe_send_raw(conn, {"type":"ERROR", "msg":"cannot_leave_private_chat"})
                    continue
                    
                with rooms_lock:
                    if room in rooms and username in rooms[room]:
                        rooms[room].discard(username)
                safe_send_raw(conn, {"type":"LEFT", "room": room})
                continue

            if typ == "DISCONNECT":
                break

            safe_send_raw(conn, {"type":"ERROR", "msg":"unknown_command"})
            
    except Exception as e:
        print("Exception in client handler:", e)
    finally:
        try:
            conn.close()
        except:
            pass
        if username:
            with clients_lock:
                if username in clients:
                    clients.pop(username)
            # Remove public key when user disconnects
            with public_keys_lock:
                if username in user_public_keys:
                    user_public_keys.pop(username)
            print(f"[DISCONNECT] {username}")
            send_user_list_to_all()

# ====== SERVER MAIN LOOP ======
def accept_loop():
    srv = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
    srv.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
    srv.bind((HOST, PORT))
    srv.listen(60)
    print(f"MiChat Server dengan Encryption listening on {HOST}:{PORT}")
    print("Supported features: RSA + AES Hybrid Encryption, Private Chats, Group Chats")
    try:
        while True:
            conn, addr = srv.accept()
            threading.Thread(target=handle_client, args=(conn, addr), daemon=True).start()
    except KeyboardInterrupt:
        print("Shutting down...")
    finally:
        srv.close()

if __name__ == "__main__":
    accept_loop()