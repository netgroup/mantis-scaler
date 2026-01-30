import pyautogui
import time
import random
import win32gui
import win32con
import win32com.client

pyautogui.FAILSAFE = False
pyautogui.PAUSE = 0.05

# --- TARGETING ---
TARGET_KEYWORDS = [
    "virussign", ".exe", ".dll", ".scr", "pafish",

    "install", "setup", "update", "wizard", "next", "avanti", "agree", "accept",

    "patch", "fix", "crack", "keygen", "activator", "generate", "rpc-dcom", "loader",

    "error", "errore", "bad image", "warning", "avviso",
    "confirm", "conferma", "attention", "attenzione", "problem",

    "password", "login", "admin", "user", "access"
]

IGNORE_KEYWORDS = [
    "mantis", "human_simulator", "task manager",
    "program manager", "cmd.exe", "powershell",
    "python", "search", "start", "cortana", "settings"
]

def is_target(title):
    t = title.lower()
    if not t: return False
    for k in IGNORE_KEYWORDS:
        if k in t: return False
    for k in TARGET_KEYWORDS:
        if k in t: return True
    return False

def get_best_window():
    target_hwnd = None
    def enum_cb(hwnd, _):
        nonlocal target_hwnd
        if not win32gui.IsWindowVisible(hwnd): return
        title = win32gui.GetWindowText(hwnd)
        if is_target(title):
            target_hwnd = hwnd
    win32gui.EnumWindows(enum_cb, None)
    return target_hwnd

def aggressive_focus(hwnd):
    try:
        if win32gui.GetForegroundWindow() == hwnd: return True
        if win32gui.IsIconic(hwnd): win32gui.ShowWindow(hwnd, win32con.SW_RESTORE)
        shell = win32com.client.Dispatch("WScript.Shell")
        shell.SendKeys('%')
        win32gui.SetForegroundWindow(hwnd)
        time.sleep(0.1)
        return True
    except: return False

def interact_with_window(hwnd):
    try:
        rect = win32gui.GetWindowRect(hwnd)
        x, y, x1, y1 = rect
        w = x1 - x
        h = y1 - y

        if w < 20 or h < 20: return

        checkbox_y = y + int(h * 0.75)
        pyautogui.click(x + int(w * 0.1), checkbox_y) 
        pyautogui.click(x + int(w * 0.25), checkbox_y)

        cx, cy = x + w // 2, y + h // 2
        pyautogui.click(cx, cy)

        btn_x = x + int(w * 0.85)
        pyautogui.click(btn_x, y + int(h * 0.90)) # Angolo basso
        pyautogui.click(btn_x, y + int(h * 0.80)) # Un po' più in alto

        pyautogui.click(cx, y + int(h * 0.85))

        for _ in range(3):
            pyautogui.press('tab')
            pyautogui.press('space')
            pyautogui.press('enter')

        pyautogui.hotkey('alt', 'n') # Next
        pyautogui.hotkey('alt', 'i') # Install
        pyautogui.hotkey('alt', 'a') # Agree / Accept
        pyautogui.hotkey('alt', 'f') # Finish

        pyautogui.press('enter')
        pyautogui.click(clicks=2)

    except Exception as e:
        print(f"Error: {e}")

def main_loop():
    print("--- HUMAN SIMULATOR ---")
    print("Monitoring for targets...")

    while True:
        try:
            hwnd = get_best_window()
            if hwnd:
                title = win32gui.GetWindowText(hwnd)
                print(f"[ATTACK] Finestra trovata: {title}", flush=True)

                if aggressive_focus(hwnd):
                    interact_with_window(hwnd)
                    time.sleep(0.8)
                else:
                    time.sleep(0.5)
            else:
                # Anti-sleep movement
                if random.random() < 0.1:
                    pyautogui.moveRel(random.choice([-2, 2]), random.choice([-2, 2]))
                time.sleep(1)

        except KeyboardInterrupt:
            break
        except Exception as e:
            print(f"Loop error: {e}")
            time.sleep(1)

if __name__ == "__main__":
    time.sleep(5)
    main_loop()