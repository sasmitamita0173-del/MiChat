import socket
import threading
import json
import tkinter as tk
from tkinter import ttk, messagebox, simpledialog
import time
import secrets
import sys
import rsa
import base64
from Crypto.Cipher import AES
from Crypto.Util.Padding import pad, unpad
from Crypto.Random import get_random_bytes

# ====== CONFIG ======
SERVER_IP = "127.0.0.1"
SERVER_PORT = 12345

PRIMARY = "#698899"     # main theme color (blue-gray)
SIDEBAR_TEXT = "#FFFFFF"
CHAT_BG = "#F6F7F9"
BUBBLE_ME = "#CDE8FF"
BUBBLE_PEER = "#ECECEC"
TEXT_COLOR = "#111111"
FONT = ("Segoe UI", 10)

# ====== Helpers ======
def safe_json_loads(s):
    try:
        return json.loads(s)
    except:
        return None

# ====== Encryption Manager ======
class EncryptionManager:
    def __init__(self):
        self.private_key = None
        self.public_key = None
        self.other_public_keys = {}  # username -> public_key
        self.session_keys = {}       # room -> AES key
        
    def generate_rsa_keys(self):
        """Generate RSA key pair untuk user"""
        (pub_key, priv_key) = rsa.newkeys(2048)
        self.public_key = pub_key
        self.private_key = priv_key
        return pub_key, priv_key
    
    def rsa_encrypt(self, message, public_key):
        """Encrypt dengan RSA public key"""
        if isinstance(message, str):
            message = message.encode('utf-8')
        encrypted = rsa.encrypt(message, public_key)
        return base64.b64encode(encrypted).decode('utf-8')
    
    def rsa_decrypt(self, encrypted_message):
        """Decrypt dengan RSA private key"""
        if isinstance(encrypted_message, str):
            encrypted_message = base64.b64decode(encrypted_message)
        decrypted = rsa.decrypt(encrypted_message, self.private_key)
        return decrypted.decode('utf-8')
    
    def generate_aes_key(self):
        """Generate random AES key"""
        return get_random_bytes(32)  # AES-256
    
    def aes_encrypt(self, message, aes_key):
        """Encrypt message dengan AES"""
        if isinstance(message, str):
            message = message.encode('utf-8')
        
        cipher = AES.new(aes_key, AES.MODE_CBC)
        ct_bytes = cipher.encrypt(pad(message, AES.block_size))
        iv = cipher.iv
        
        return base64.b64encode(iv + ct_bytes).decode('utf-8')
    
    def aes_decrypt(self, encrypted_message, aes_key):
        """Decrypt message dengan AES"""
        if isinstance(encrypted_message, str):
            encrypted_message = base64.b64decode(encrypted_message)
        
        iv = encrypted_message[:16]
        ct = encrypted_message[16:]
        
        cipher = AES.new(aes_key, AES.MODE_CBC, iv)
        pt = unpad(cipher.decrypt(ct), AES.block_size)
        return pt.decode('utf-8')
    
    def setup_room_encryption(self, room, username):
        """Setup encryption untuk room/private chat"""
        if room not in self.session_keys:
            aes_key = self.generate_aes_key()
            self.session_keys[room] = aes_key
            
            # Untuk private chat, encrypt AES key dengan public key partner
            if room.startswith("private:"):
                parts = room.split(":")
                if len(parts) == 3:
                    other_user = parts[1] if parts[2] == username else parts[2]
                    if other_user in self.other_public_keys:
                        other_pub_key = self.other_public_keys[other_user]
                        aes_key_b64 = base64.b64encode(aes_key).decode('utf-8')
                        encrypted_aes_key = self.rsa_encrypt(aes_key_b64, other_pub_key)
                        return encrypted_aes_key
        return None

# ====== Scrollable Frame helper ======
class ScrollableFrame(ttk.Frame):
    def __init__(self, container, *args, **kwargs):
        super().__init__(container, *args, **kwargs)
        self.canvas = tk.Canvas(self, bg=CHAT_BG, highlightthickness=0)
        self.vsb = ttk.Scrollbar(self, orient="vertical", command=self.canvas.yview)
        self.inner = ttk.Frame(self.canvas)
        self.inner_id = self.canvas.create_window((0,0), window=self.inner, anchor="nw")
        self.canvas.configure(yscrollcommand=self.vsb.set)
        self.canvas.pack(side="left", fill="both", expand=True)
        self.vsb.pack(side="right", fill="y")
        self.inner.bind("<Configure>", self._on_frame_configure)
        self.canvas.bind("<Configure>", self._on_canvas_configure)

    def _on_frame_configure(self, _):
        self.canvas.configure(scrollregion=self.canvas.bbox("all"))

    def _on_canvas_configure(self, event):
        self.canvas.itemconfig(self.inner_id, width=event.width)

    def scroll_to_bottom(self):
        self.canvas.yview_moveto(1.0)

# ====== Main App ======
class MiChatClientApp:
    def __init__(self):
        self.sock = None
        self.f = None
        self.receiver_thread = None
        self.username = None

        # Encryption
        self.encryption = EncryptionManager()
        self.encryption_enabled = True

        # Local stores
        self.rooms = {}            # room -> list of messages
        self.room_display = {}     # room -> display name
        self.current_room = None
        self.msg_ids_seen = {}     # room -> set(msg_id)

        # Build UI
        self.root = tk.Tk()
        self.root.title("MiChat - Secure Chat")
        self.root.geometry("1000x700")
        self.root.configure(bg=CHAT_BG)
        self.build_login_ui()
        self.root.protocol("WM_DELETE_WINDOW", self.on_close)
        self.root.mainloop()

    # ---------------- LOGIN UI ----------------
    def build_login_ui(self):
        self.login_frame = ttk.Frame(self.root, padding=20)
        self.login_frame.place(relx=0.5, rely=0.5, anchor="center")

        lbl_title = tk.Label(self.login_frame, text="MiChat 🔒", font=("Segoe UI", 24, "bold"), fg=PRIMARY)
        lbl_title.grid(row=0, column=0, columnspan=2, pady=(0,12))

        ttk.Label(self.login_frame, text="Username:").grid(row=1, column=0, sticky="e", padx=6, pady=6)
        self.ent_user = ttk.Entry(self.login_frame, width=30); self.ent_user.grid(row=1, column=1, pady=6)

        ttk.Label(self.login_frame, text="Password:").grid(row=2, column=0, sticky="e", padx=6, pady=6)
        self.ent_pass = ttk.Entry(self.login_frame, width=30, show="*"); self.ent_pass.grid(row=2, column=1, pady=6)

        ttk.Label(self.login_frame, text="Server IP:").grid(row=3, column=0, sticky="e", padx=6, pady=6)
        self.ent_ip = ttk.Entry(self.login_frame, width=30); self.ent_ip.insert(0, SERVER_IP); self.ent_ip.grid(row=3, column=1)

        ttk.Label(self.login_frame, text="Port:").grid(row=4, column=0, sticky="e", padx=6, pady=6)
        self.ent_port = ttk.Entry(self.login_frame, width=30); self.ent_port.insert(0, str(SERVER_PORT)); self.ent_port.grid(row=4, column=1)

        btn_frame = ttk.Frame(self.login_frame)
        btn_frame.grid(row=5, column=0, columnspan=2, pady=12)
        ttk.Button(btn_frame, text="Register", command=self.do_register).pack(side="left", padx=6)
        ttk.Button(btn_frame, text="Login", command=self.do_login).pack(side="left", padx=6)

    # ---------------- NETWORK ACTIONS ----------------
    def do_register(self):
        user = self.ent_user.get().strip(); pw = self.ent_pass.get()
        ip = self.ent_ip.get().strip()
        try:
            port = int(self.ent_port.get().strip())
        except:
            messagebox.showerror("Error", "Port harus angka"); return
        if not user or not pw:
            messagebox.showerror("Error", "Isi username & password"); return
        try:
            s = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
            s.connect((ip, port))
            s.sendall((json.dumps({"type":"REGISTER","username":user,"password":pw})+"\n").encode("utf-8"))
            f = s.makefile("r", encoding="utf-8", newline="\n")
            resp = f.readline()
            s.close()
            if not resp:
                messagebox.showerror("Error","No response from server"); return
            obj = json.loads(resp)
            if obj.get("type")=="REGISTER" and obj.get("ok"):
                messagebox.showinfo("OK","Register sukses — sekarang login")
            else:
                reason = obj.get("reason","unknown"); messagebox.showerror("Register failed", reason)
        except Exception as e:
            messagebox.showerror("Error", f"Gagal register: {e}")

    def do_login(self):
        user = self.ent_user.get().strip(); pw = self.ent_pass.get()
        ip = self.ent_ip.get().strip()
        try:
            port = int(self.ent_port.get().strip())
        except:
            messagebox.showerror("Error", "Port harus angka"); return
        if not user or not pw:
            messagebox.showerror("Error", "Isi username & password"); return
        try:
            self.sock = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
            self.sock.connect((ip, port))
            self.f = self.sock.makefile("r", encoding="utf-8", newline="\n")
            self.sock.sendall((json.dumps({"type":"LOGIN","username":user,"password":pw})+"\n").encode("utf-8"))
            resp = self.f.readline()
            if not resp:
                messagebox.showerror("Error","No response from server"); self.sock.close(); self.sock=None; return
            obj = json.loads(resp)
            if obj.get("type")=="LOGIN" and obj.get("ok"):
                self.username = user
                
                # Generate RSA keys setelah login sukses
                pub_key, priv_key = self.encryption.generate_rsa_keys()
                pub_key_str = base64.b64encode(pub_key.save_pkcs1()).decode('utf-8')
                
                self.login_frame.destroy()
                self.build_main_ui()
                
                # Kirim public key ke server
                self.send_cmd({"type":"SET_PUBLIC_KEY", "public_key": pub_key_str})
                
                # start receiver thread
                self.receiver_thread = threading.Thread(target=self.receiver_loop, daemon=True)
                self.receiver_thread.start()
                
                # request initial lists
                self.send_cmd({"type":"LIST_USERS"})
                self.send_cmd({"type":"LIST_ROOMS"})
            else:
                reason = obj.get("reason","login_failed"); messagebox.showerror("Login failed", reason)
                try: self.sock.close(); self.sock=None
                except: pass
        except Exception as e:
            messagebox.showerror("Error", f"Gagal connect/login: {e}")
            try:
                if self.sock: self.sock.close(); self.sock=None
            except: pass

    def send_cmd(self, obj):
        try:
            s = json.dumps(obj, ensure_ascii=False) + "\n"
            self.sock.sendall(s.encode("utf-8"))
        except Exception:
            pass

    # ---------------- MAIN UI ----------------
    def build_main_ui(self):
        # Root layout: left sidebar + right chat panel
        self.sidebar = tk.Frame(self.root, bg=PRIMARY, width=300)
        self.sidebar.pack(side="left", fill="y")
        self.sidebar.pack_propagate(False)

        # Top app name
        app_lbl = tk.Label(self.sidebar, text="MiChat 🔒", bg=PRIMARY, fg=SIDEBAR_TEXT, font=("Segoe UI", 16, "bold"))
        app_lbl.pack(fill="x", pady=(12,6), padx=12)

        # Chats header
        tk.Label(self.sidebar, text="Chats", bg=PRIMARY, fg=SIDEBAR_TEXT, font=("Segoe UI", 10, "bold")).pack(anchor="w", padx=12, pady=(6,0))

        # Chat list (rooms)
        self.lb_rooms = tk.Listbox(self.sidebar, bg=PRIMARY, fg=SIDEBAR_TEXT, bd=0, highlightthickness=0, activestyle="none",
                                   selectbackground="#4f6b6f", font=FONT, height=8)
        self.lb_rooms.pack(fill="x", padx=12, pady=(6,4))
        self.lb_rooms.bind("<<ListboxSelect>>", self.on_room_select)

        # Buttons create
        btnf = tk.Frame(self.sidebar, bg=PRIMARY)
        btnf.pack(fill="x", padx=12, pady=(4,10))
        ttk.Style().configure("Sidebar.TButton", padding=6)
        ttk.Button(btnf, text="New Group", command=self.create_group).pack(side="left", expand=True, fill="x", padx=4)

        # Users header
        tk.Label(self.sidebar, text="Contacts", bg=PRIMARY, fg=SIDEBAR_TEXT, font=("Segoe UI", 10, "bold")).pack(anchor="w", padx=12, pady=(8,0))
        self.lb_users = tk.Listbox(self.sidebar, bg=PRIMARY, fg=SIDEBAR_TEXT, bd=0, highlightthickness=0, activestyle="none",
                                   selectbackground="#4f6b6f", font=FONT)
        self.lb_users.pack(fill="both", expand=True, padx=12, pady=(6,12))
        self.lb_users.bind("<Double-Button-1>", lambda e: self.create_private_from_selection())

        # Right: chat panel
        self.chat_panel = tk.Frame(self.root, bg=CHAT_BG)
        self.chat_panel.pack(side="right", fill="both", expand=True)

        # chat header (room title)
        self.chat_header = tk.Frame(self.chat_panel, bg=PRIMARY, height=60)
        self.chat_header.pack(fill="x")
        self.chat_header.pack_propagate(False)
        self.lbl_room_title = tk.Label(self.chat_header, text="Pilih chat atau kontak di sebelah kiri", bg=PRIMARY, fg=SIDEBAR_TEXT, font=("Segoe UI", 14, "bold"))
        self.lbl_room_title.pack(side="left", padx=12)

        # Encryption status
        self.lbl_enc_status = tk.Label(self.chat_header, text="", bg=PRIMARY, fg=SIDEBAR_TEXT, font=("Segoe UI", 10))
        self.lbl_enc_status.pack(side="right", padx=12)

        # messages area
        self.messages_area = ScrollableFrame(self.chat_panel)
        self.messages_area.pack(fill="both", expand=True, padx=12, pady=12)

        # input area
        input_frame = tk.Frame(self.chat_panel, bg=CHAT_BG)
        input_frame.pack(fill="x", padx=12, pady=(0,12))
        self.entry = tk.Entry(input_frame, font=FONT)
        self.entry.pack(side="left", fill="x", expand=True, ipady=8, padx=(0,8))
        self.entry.bind("<Return>", lambda e: self.on_send())
        send_btn = tk.Button(input_frame, text="Send", bg=PRIMARY, fg=SIDEBAR_TEXT, command=self.on_send)
        send_btn.pack(side="right")

        # Load initial rooms from server
        self.refresh_room_list()

    # ---------------- Room & display helpers ----------------
    def room_display_name(self, room):
        if room.startswith("private:"):
            parts = room.split(":")
            if len(parts) == 3:
                a, b = parts[1], parts[2]
                other = a if b == self.username else b
                return f"💬 {other}"
        elif not room.startswith("private:"):
            return f"👥 {room}"
        return room

    def add_room_local(self, room):
        if room not in self.rooms:
            self.rooms[room] = []
            self.msg_ids_seen[room] = set()
            self.room_display[room] = self.room_display_name(room)

    def refresh_room_list(self):
        self.lb_rooms.delete(0, "end")
        rooms_sorted = sorted(self.rooms.keys(), key=lambda r: self.room_display_name(r))
        for r in rooms_sorted:
            display = self.room_display.get(r, self.room_display_name(r))
            self.lb_rooms.insert("end", display)

    def refresh_user_list(self, users):
        self.lb_users.delete(0, "end")
        for u in users:
            if u != self.username:
                self.lb_users.insert("end", u)

    # ---------------- Open / create chats ----------------
    def on_room_select(self, evt=None):
        sel = self.lb_rooms.curselection()
        if not sel:
            return
        item = self.lb_rooms.get(sel[0])
        room = None
        for r, display in self.room_display.items():
            if display == item:
                room = r
                break
        if room is None:
            for r in self.rooms.keys():
                if self.room_display_name(r) == item:
                    room = r
                    break
        if room:
            self.open_room(room)

    def open_room(self, room):
        self.current_room = room
        self.add_room_local(room)
        display_name = self.room_display.get(room, self.room_display_name(room))
        self.lbl_room_title.config(text=display_name)
        
        # Update encryption status
        if room.startswith("private:") and room in self.encryption.session_keys:
            self.lbl_enc_status.config(text="🔒 End-to-End Encrypted")
        else:
            self.lbl_enc_status.config(text="")
            
        # clear messages area
        for child in self.messages_area.inner.winfo_children():
            child.destroy()
        # request history from server
        self.send_cmd({"type":"LIST_HISTORY", "room": room})

    def get_user_public_key(self, username):
        """Request public key dari user lain"""
        self.send_cmd({"type":"GET_PUBLIC_KEY", "username": username})

    def create_private_from_selection(self):
        sel = self.lb_users.curselection()
        if not sel:
            messagebox.showinfo("Info", "Pilih kontak lalu double-click.")
            return
        other = self.lb_users.get(sel[0])
        if other == self.username:
            messagebox.showinfo("Info", "Tidak bisa membuat private chat ke diri sendiri.")
            return
        
        # Request public key user lain terlebih dahulu
        self.get_user_public_key(other)
        
        # Tunggu sebentar lalu buat private chat
        self.root.after(1000, lambda: self.send_cmd({"type":"JOIN_PRIVATE", "other": other}))

    def create_group(self):
        roomname = simpledialog.askstring("Nama group", "Masukkan nama group unik:")
        if not roomname:
            return
        members = simpledialog.askstring("Anggota", "Masukkan username anggota (pisah koma):")
        members_list = [m.strip() for m in (members or "").split(",") if m.strip()]
        self.send_cmd({"type":"CREATE_GROUP", "room": roomname, "members": members_list})

    # ---------------- Messaging dengan Encryption ----------------
    def _create_bubble(self, msgobj):
        sender = msgobj.get("sender")
        text = msgobj.get("message")
        ts = msgobj.get("timestamp", int(time.time()))
        mid = msgobj.get("msg_id")

        container = tk.Frame(self.messages_area.inner, bg=CHAT_BG)
        container.pack(fill="x", pady=4)

        is_me = (sender == self.username)
        if is_me:
            bubble = tk.Label(container, text=text, font=FONT, bg=BUBBLE_ME, fg=TEXT_COLOR,
                              justify="left", wraplength=520, padx=10, pady=6, bd=0, anchor="e")
            bubble.pack(anchor="e", padx=(80,6))
            time_lbl = tk.Label(container, text=time.strftime("%H:%M", time.localtime(ts)), font=("Segoe UI",8), bg=CHAT_BG, fg="#444")
            time_lbl.pack(anchor="e", padx=(0,12))
        else:
            if not self.current_room.startswith("private:"):
                header = tk.Label(container, text=f"{sender}", font=("Segoe UI",8,"bold"), bg=CHAT_BG, fg="#333")
                header.pack(anchor="w", padx=(8,0))
            bubble = tk.Label(container, text=text, font=FONT, bg=BUBBLE_PEER, fg=TEXT_COLOR,
                              justify="left", wraplength=520, padx=10, pady=6, bd=0, anchor="w")
            bubble.pack(anchor="w", padx=(6,80))
            time_lbl = tk.Label(container, text=time.strftime("%H:%M", time.localtime(ts)), font=("Segoe UI",8), bg=CHAT_BG, fg="#444")
            time_lbl.pack(anchor="w", padx=(6,0))

        room = self.current_room
        if mid:
            self.msg_ids_seen.setdefault(room, set()).add(mid)

        self.messages_area.scroll_to_bottom()

    def append_local_message(self, room, msgobj, show_widget=True):
        self.add_room_local(room)
        self.rooms.setdefault(room, []).append(msgobj)
        self.msg_ids_seen.setdefault(room, set()).add(msgobj.get("msg_id"))
        if room == self.current_room and show_widget:
            self._create_bubble(msgobj)

    def on_send(self):
        if not self.current_room:
            messagebox.showinfo("Info", "Pilih chat terlebih dahulu.")
            return
        text = self.entry.get().strip()
        if not text:
            return
        
        mid = secrets.token_hex(8)
        ts_local = int(time.time())
        
        # ENKRIPSI PESAN
        encrypted_data = None
        if self.encryption_enabled and self.current_room.startswith("private:"):
            # Setup encryption untuk private chat jika belum ada
            if self.current_room not in self.encryption.session_keys:
                encrypted_aes_key = self.encryption.setup_room_encryption(self.current_room, self.username)
            
            if self.current_room in self.encryption.session_keys:
                aes_key = self.encryption.session_keys[self.current_room]
                encrypted_message = self.encryption.aes_encrypt(text, aes_key)
                encrypted_data = {
                    "encrypted": True,
                    "message": encrypted_message,
                    "aes_key_encrypted": None
                }
                
                # Untuk private chat, kirim encrypted AES key
                parts = self.current_room.split(":")
                if len(parts) == 3:
                    other_user = parts[1] if parts[2] == self.username else parts[2]
                    if other_user in self.encryption.other_public_keys:
                        other_pub_key = self.encryption.other_public_keys[other_user]
                        aes_key_b64 = base64.b64encode(aes_key).decode('utf-8')
                        encrypted_aes_key = self.encryption.rsa_encrypt(aes_key_b64, other_pub_key)
                        encrypted_data["aes_key_encrypted"] = encrypted_aes_key
        
        msgobj = {
            "sender": self.username, 
            "message": text, 
            "timestamp": ts_local, 
            "msg_id": mid,
            "encrypted": encrypted_data is not None,
            "encrypted_data": encrypted_data
        }
        
        # optimistic local append
        self.append_local_message(self.current_room, msgobj, show_widget=True)
        
        # send to server
        send_obj = {
            "type":"SEND", 
            "room": self.current_room, 
            "message": text, 
            "msg_id": mid
        }
        
        # Jika encrypted, kirim data encrypted
        if encrypted_data:
            send_obj["encrypted"] = True
            send_obj["encrypted_data"] = encrypted_data
            send_obj["message"] = encrypted_data["message"]
        
        self.send_cmd(send_obj)
        self.entry.delete(0, "end")

    # ---------------- Receiver dengan Decryption ----------------
    def receiver_loop(self):
        try:
            while True:
                line = self.f.readline()
                if not line:
                    break
                obj = safe_json_loads(line)
                if not obj:
                    continue
                    
                typ = obj.get("type")
                
                if typ == "USERS":
                    users = obj.get("users", [])
                    self.root.after(0, lambda: self.refresh_user_list(users))
                    
                elif typ == "ROOMS":
                    rooms = obj.get("rooms", [])
                    for r in rooms:
                        self.add_room_local(r)
                        self.room_display[r] = self.room_display_name(r)
                    self.root.after(0, self.refresh_room_list)
                    
                elif typ == "ROOM_ADDED":
                    room = obj.get("room")
                    if room:
                        self.add_room_local(room)
                        self.room_display[room] = self.room_display_name(room)
                        self.root.after(0, self.refresh_room_list)
                        # Auto-open private chat baru
                        if room.startswith("private:"):
                            self.root.after(100, lambda: self.open_room(room))
                            
                elif typ == "PUBLIC_KEY":
                    target_user = obj.get("username")
                    pub_key_str = obj.get("public_key")
                    if pub_key_str and target_user:
                        # Convert string kembali ke RSA public key object
                        pub_key_bytes = base64.b64decode(pub_key_str)
                        pub_key = rsa.PublicKey.load_pkcs1(pub_key_bytes)
                        self.encryption.other_public_keys[target_user] = pub_key
                        print(f"Got public key for {target_user}")
                        
                elif typ == "MSG":
                    room = obj.get("room")
                    sender = obj.get("sender")
                    message = obj.get("message")
                    timestamp = obj.get("timestamp")
                    mid = obj.get("msg_id")
                    encrypted = obj.get("encrypted", False)
                    encrypted_data = obj.get("encrypted_data")
                    
                    if room is None or mid is None:
                        continue
                        
                    # DEKRIPSI PESAN JIKA DIENKRIPSI
                    decrypted_message = message
                    if encrypted and encrypted_data and sender != self.username:
                        try:
                            # Untuk private chat, setup AES key jika belum ada
                            if room.startswith("private:") and room not in self.encryption.session_keys:
                                if "aes_key_encrypted" in encrypted_data:
                                    encrypted_aes_key = encrypted_data["aes_key_encrypted"]
                                    aes_key_b64 = self.encryption.rsa_decrypt(encrypted_aes_key)
                                    aes_key = base64.b64decode(aes_key_b64)
                                    self.encryption.session_keys[room] = aes_key
                                    print(f"Setup AES encryption for {room}")
                            
                            # Decrypt message
                            if room in self.encryption.session_keys:
                                aes_key = self.encryption.session_keys[room]
                                decrypted_message = self.encryption.aes_decrypt(message, aes_key)
                        except Exception as e:
                            print(f"Decryption error: {e}")
                            decrypted_message = "[Encrypted message - decryption failed]"
                    
                    # dedupe
                    if mid in self.msg_ids_seen.setdefault(room, set()):
                        continue
                        
                    msgobj = {
                        "sender": sender, 
                        "message": decrypted_message, 
                        "timestamp": timestamp, 
                        "msg_id": mid
                    }
                    
                    self.append_local_message(room, msgobj, show_widget=(room == self.current_room))
                    
                elif typ == "HISTORY":
                    room = obj.get("room")
                    history = obj.get("history", [])
                    if room is None:
                        continue
                    self.rooms[room] = []
                    self.msg_ids_seen[room] = set()
                    for m in history:
                        mid = m.get("msg_id")
                        if mid and mid not in self.msg_ids_seen[room]:
                            # Handle encrypted history messages
                            if m.get("encrypted") and m.get("encrypted_data"):
                                try:
                                    if room in self.encryption.session_keys:
                                        aes_key = self.encryption.session_keys[room]
                                        decrypted_msg = self.encryption.aes_decrypt(m["message"], aes_key)
                                        m["message"] = decrypted_msg
                                except:
                                    m["message"] = "[Encrypted message]"
                            self.rooms[room].append(m)
                            self.msg_ids_seen[room].add(mid)
                    if room == self.current_room:
                        self.root.after(0, self._render_current_room_messages)
                        
                elif typ == "ERROR":
                    msg = obj.get("msg", "")
                    if msg == "user_not_found":
                        self.root.after(0, lambda: messagebox.showerror("Error", "User tidak ditemukan"))
                        
        except Exception as e:
            print("Receiver stopped:", e)
        finally:
            try:
                if self.sock:
                    self.sock.close()
            except:
                pass

    def _render_current_room_messages(self):
        for child in self.messages_area.inner.winfo_children():
            child.destroy()
        for m in self.rooms.get(self.current_room, []):
            self._create_bubble(m)

    # ---------------- Misc / Close ----------------
    def on_close(self):
        try:
            if self.sock:
                self.send_cmd({"type":"DISCONNECT"})
                self.sock.close()
        except:
            pass
        self.root.destroy()
        try:
            sys.exit(0)
        except:
            pass

if __name__ == "__main__":
    MiChatClientApp()