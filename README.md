# IPShare

A small app for two friends. The friend uses the Windows app, and the host can be a Windows PC or a Linux PC/server (terminal script). It works like an exit node in Tailscale, with the focus on low ping (delay). While it is on:

1. Your friend's internet traffic goes through your PC. Websites see your IP address, not your friend's. Your friend's PC talks straight to your PC, with no relay server in the middle.
2. You can swap files through a shared folder.
3. Connecting runs a ping test before and after the tunnel starts, so you can see if the tunnel helps (for example for a game server).

All of this uses a private, encrypted tunnel (WireGuard) between the two PCs. There are no accounts and no relay server. The optional 4-digit code uses a free public message board (ntfy.sh) only so the two PCs can find each other (see "Join with a 4-digit code").

## What you need

- Two PCs, both online: your PC (the host) and your friend's PC (Windows 10 or 11). The host can be Windows 10 or 11 with the app, or Linux with `ipshare_linux_host.py` (see "Linux host" below).
- The IPShare folder on both PCs: `Start IPShare.bat`, `Setup IPShare.ps1`, `IPShare.pyw` and this `README.md`. They are all in `IPShare.zip`. Put them in one folder, for example `C:\IPShare`. The Linux host also needs `ipshare_linux_host.py` (it is in the same zip). You can download `IPShare.zip` from the Releases page of the GitHub repository.
- Internet access during the first start on each PC. The setup downloads Python and WireGuard for you.

You do not need to install Python or WireGuard by hand. The setup does it on each PC.

## First start on each PC (installs Python and WireGuard)

1. Unzip `IPShare.zip` (right-click the zip, then **Extract All**).
2. Double-click **`Start IPShare.bat`**.
3. Press **Yes** on the Windows administrator prompt. The setup needs it to install Python and WireGuard, and to set up the tunnel later.
4. Wait. A console window shows the progress. For each missing part, the setup downloads the official file and installs it without questions:
   - Python 3.12 from python.org (for all users; it includes Tkinter, which the window needs).
   - WireGuard for Windows from wireguard.com (the MSI file for your PC's type: amd64, arm64 or x86).
   This can take a few minutes. The files are checked with their digital signatures before they run.
5. IPShare opens by itself when the setup is done.

After the first start, `Start IPShare.bat` opens IPShare directly (still with one administrator prompt).

If the setup cannot install something, it shows the reason and waits. You can then install the missing part by hand from https://www.python.org/downloads/ (tick "Add python.exe to PATH") and https://www.wireguard.com/install/, then run `Start IPShare.bat` again.

If Windows shows a blue box "Windows protected your PC", click **More info**, then **Run anyway**. The files come from your own IPShare folder.

## On your PC (the host)

1. Double-click **`Start IPShare.bat`** and press **Yes** on the Windows administrator prompt. On the first start, the setup installs Python and WireGuard first (see above), then IPShare opens.
2. In the **"My PC (host)"** tab, choose a **Shared folder** (the default is `Downloads\IPShare`).
3. Press **"Start sharing"**. The tab shows a **4-digit code for your friend** (for example `2982`).
4. Send the code to your friend on any chat app (WhatsApp, Discord, and so on). Your friend types it in the app and presses **"Join with code"**. Your PC then asks **"Code 2982: a friend wants to connect through your PC. Yes/No?"**. Press **Yes** only if your friend is joining now.
5. You can also press **"Copy invite for friend"** and send the invite instead. The invite and the code do the same thing.

Keep the app open and your PC on and online while your friend is connected.

## Join with a 4-digit code

- **Host:** when sharing starts, you get a 4-digit code (for example `2982`). Press **"New 4-digit code"** to make a new one. A code works **once**, stops after **10 minutes**, and the old code stops when you make a new one. After your friend joins with a code, your PC restarts the tunnel with your friend's own key, so the old invite stops working. Press **"New 4-digit code"** if another friend should join later.
- **Friend:** in the **"My friend's PC (join)"** tab, type the 4-digit code and press **"Join with code"**. Wait a few seconds. Your friend's PC asks them to press **Yes**. If they press No, the app tells you. After Yes, the app connects like with an invite: ping test, "Check my visible IP", shared folder.
- **How the code finds the host:** the host posts its public key and internet address on a free public message board (ntfy.sh) under the name of the code. Your friend's app reads that post, makes its own new key pair, and posts its public key there. Private keys never leave a PC. The host allows the join only after you press Yes.
- The code is short on purpose, so use a new code for each join and only when your friend is joining. The board allows about one request every 5 seconds from one internet address, so the app checks for news every 6 seconds. If the board does not answer, the app tells you and you can try again or use the invite.

## Linux host (terminal server, optional)

You can also use a Linux PC or server as the host. The host then runs in a terminal window (no window with buttons). Your friend still uses the Windows app on the "My friend's PC (join)" tab as usual.

What you need on the Linux host:

- A Linux PC or server with internet access, and a root (sudo) account.
- WireGuard tools: `sudo apt install wireguard` (Debian/Ubuntu), `sudo dnf install wireguard-tools` (Fedora), or `sudo pacman -S wireguard-tools` (Arch).
- `iptables` or `nft` (nftables) for internet sharing. Most Linux systems already have one of them.
- Python 3 (3.8 or newer, standard library only).

Steps:

1. Copy `ipshare_linux_host.py` to the Linux PC.
2. Run the check: `sudo python3 ipshare_linux_host.py --check`. It lists any missing program.
3. Run the server: `sudo python3 ipshare_linux_host.py --folder /srv/ipshare` (the folder is shared with your friend; the default is `~/IPShareShare`).
4. The terminal shows each step. The script makes the keys and the WireGuard tunnel (`/etc/wireguard/ipshare-host.conf`), turns on IPv4 forwarding and internet sharing (NAT) on the network card that connects to the internet, starts the shared folder page, and asks the router (UPnP) to open UDP port 51820. If UPnP fails, open UDP port 51820 on the router yourself and send it to the Linux PC's local IP address.
5. The script prints the invite and a 4-digit code for your friend. Send the code (or the invite). For the code: your friend types it in the Windows app and presses **Join with code**, then you type `a` and press Enter here to allow (only if your friend is joining now). With the invite: your friend pastes it into the Windows app and presses **Connect**. After that the Windows app works as with a Windows host: ping test, "Check my visible IP", shared folder at `http://10.77.0.1:8765/`.
6. Keep the terminal window open while your friend is connected. Type `i` and press Enter to show the invite again, `n` for a new invite (the old invite and the old code stop working), `c` for a new 4-digit code, `a` to allow a friend who joined with the code, `s` for the status, or `q` to stop sharing. Ctrl+C also stops.

The terminal shows the friend's status, for example `Friend: connected (last handshake 4 s ago); received 1.2 MB, sent 3.4 MB`. The friend's Windows app still reconnects by itself after a drop.

Notes for the Linux host:

- Keys, settings and the saved invite are in `/etc/ipshare/` (only root can read them).
- If a firewall is on (for example ufw or firewalld), also allow UDP 51820 and, through the tunnel, TCP 8765.
- The script needs `sudo` and does not add itself to startup. After a reboot, run the same `sudo python3 ...` command again.
- The script does not touch the normal internet of the Linux PC. Press `q` or Ctrl+C, and the tunnel and the sharing rules are removed.
- It was checked on Linux only with the tunnel and firewall commands simulated (the test machine has no WireGuard and no root), so the real `wg-quick` and firewall steps were not run yet.

## On your friend's PC (the join side)

1. Double-click **`Start IPShare.bat`** and press **Yes** on the Windows administrator prompt. On the first start, the setup installs Python and WireGuard first (see above), then IPShare opens.
2. Open the **"My friend's PC (join)"** tab.
3. Type the 4-digit code from your friend and press **"Join with code"**, then press **Yes** on your friend's PC when their app asks. Or press **"Paste from clipboard"** (copy the invite message first) and then **"Connect"**.
4. Press **"Check my visible IP"**. It must show the host's public IP address.
5. Press **"Open shared folder"**. A web page opens at `http://10.77.0.1:8765/`. There you can download files from the host's shared folder and upload files into it.

While connected, all internet traffic from the friend's PC uses the host's connection. Press **"Disconnect"** to get the normal connection back.

## File sharing

- The host puts files into the shared folder.
- The friend opens `http://10.77.0.1:8765/` in a browser and can download them.
- The friend can also drop files onto that page. The files go into the same shared folder on the host PC.
- Only the tunnel address `10.77.0.1` serves the page. Other PCs on the network cannot open it.

## Ping and latency

Ping is the delay between a PC and a server, in milliseconds (ms). This app tries to keep it low:

- The tunnel is direct: your friend's PC talks to your PC, with no relay server in the middle.
- It uses WireGuard's Windows driver, a direct UDP connection, a keepalive every 25 seconds (the route stays open when idle), automatic MTU, and fast DNS servers (1.1.1.1 and 8.8.8.8).
- While connected, your friend's ping to a server is about: (ping between the two PCs) + (your PC's ping to that server).

When your friend presses **Connect**, the app runs the ping test by itself:

- Just before the tunnel starts, it pings the address in the "Ping test to" box (default `1.1.1.1`; type a game server's IP address to test that server instead) and saves that direct result as the "before" number. The ping command uses IPv4 only, because the tunnel forwards IPv4.
- After the tunnel is up, it pings the same address again through your PC. The Ping test line shows the average time, the lowest time of the test pings, the "before" ping, the difference (for example "22 ms higher" or "13 ms LOWER"), and the tunnel delay to your PC.
- The line ends with a **Best choice**: keep the tunnel on when the ping is LOWER through your friend's PC, or press **Disconnect** when your own connection is faster. If both are the same, it says so.
- The "lowest" number is the best single reply in that test: the lowest ping your line can give at that moment. The app uses the average for the Best choice, because one lucky reply would make the lowest number look too good.
- You can still type another address and press **Test ping** at any time. While connected, the app compares it with your last direct test of that same address (if there is one).
- **Host PC:** **Test ping** shows your own ping to the address (average and lowest; your friend's traffic gets this delay from your PC) and the tunnel ping to your friend's PC (the extra delay your friend gets).

To get the lowest ping possible:

- Connect both PCs to the router with an Ethernet cable. Wi-Fi adds delay and spikes. If you must use Wi-Fi, use 5 GHz or 6 GHz near the router.
- Close big downloads, updates, cloud sync and video streams on both PCs while playing.
- A friend in the same country or city keeps the tunnel delay small. No setting can remove the distance between the two PCs: the tunnel always adds the ping between the two PCs.
- On the host PC, turn off network card power saving: Device Manager, Network adapters, your adapter, Properties, Power Management, untick "Allow the computer to turn off this device to save power". Set Windows Power mode to "Best performance".
- If the router has "QoS" or "Smart Queue"/"SQM", turn it on. Then one big download does not raise the ping for everyone.
- Update the network card driver from the PC maker's website.
- Use the tunnel only when the ping test says the ping is lower through your friend. For games, pick the nearest server region.
- Changing DNS servers does not lower the ping of a game that is already running. The app uses fast DNS servers (1.1.1.1 and 8.8.8.8) so web addresses look up quickly.

## Automatic reconnect

If the tunnel stops by itself (for example the WireGuard service stops, or the tunnel adapter goes away), the app notices within a few seconds and brings the tunnel back by itself:

- **Friend's PC:** it starts the tunnel again from the saved invite. Your friend's internet comes back without pressing **Connect** again. The Ping test result stays on the screen.
- **Host PC:** it starts the tunnel again, turns internet sharing back on, and restarts the shared folder page. The invite and the Ping test result stay as they are.
- If a try fails, the app waits 5, 10, 20, then 30 seconds between tries and keeps trying. The Activity box and the status line show each try.
- Press **Disconnect** (friend) or **Stop sharing** (host) to stop the automatic tries.
- A reconnect cannot fix a broken router or a changed public IP address on the host. If the host's public IP address changed, press **Stop sharing** and **Start sharing** on the host, then send the new invite.
- When your friend's PC cannot reach your PC (your PC is off or offline) but the tunnel itself is fine, the app does not reinstall anything. The tunnel reconnects on its own when your PC is back.

## If the friend cannot connect

- The host's app tries to open UDP port **51820** on your router by itself (UPnP). The Activity box tells you if that worked.
- If it did not work: open UDP port **51820** on your router and send it to the host PC's local IP address. That IP address is in the Activity box. Every router is different: look for "Port Forwarding" or "Virtual Server" in the router settings. Then press **"Stop sharing"** and **"Start sharing"** again.
- Your public IP address can change when your router reconnects to your provider. If the friend cannot connect later, press **"Copy invite for friend"** again and send the new invite.
- If your provider uses a shared address (CGNAT), your router's WAN IP is different from the public IP the app shows. The host's app writes a note about this in the Activity box. In that case a direct connection from outside does not work.
- Windows may need Internet Connection Sharing for this. The app tries Windows NAT first and switches to Internet Connection Sharing automatically if NAT is not available.
- If something fails, the **Activity** box shows why. More detail is saved in `%APPDATA%\IPShare\error.log`.

## How to stop

- Host: press **"Stop sharing"**.
- Friend: press **"Disconnect"**.
- Closing the window also stops everything, after a question.

## Good to know

- Websites see the host's IP address. Your friend's traffic uses your internet connection and your upload speed. Every device on the same connection shares the speed.
- Do not open two copies of IPShare on one PC.
- Only send the invite or the code to a friend you trust. The invite works like a key to your internet connection and to the shared folder. Press **"New invite"** to make the old invite useless.
- The 4-digit code is short, so anyone who guesses it could ask to join. You must press **Yes** on your PC before anyone is allowed in. Use a new code for each friend and only while your friend is joining.
- The host PC must stay on. If it goes off, the friend has no internet until they press **"Disconnect"**.
- While the friend is connected, the friend's PC cannot use other devices on its own home network (printers, other PCs). That is how a full tunnel works.
- IPv6 is sent into the tunnel and not forwarded. So websites use IPv4 and show the host's IP address. This stops IPv6 from leaking the friend's real address.
- The friend's PC must be Windows. The host can be Windows, or Linux with `ipshare_linux_host.py`. One friend at a time.
- Internet providers may have rules about sharing your connection. Check yours if you are not sure.

## Using the invite without this app (optional)

The invite text is also a normal WireGuard configuration file. Save the text between the two marker lines as `IPShareFriend.conf`, import it into the official WireGuard app on the friend's PC, and activate it. To use file sharing that way, open `http://10.77.0.1:8765/` in a browser while the tunnel is active.

## Limits of this version

- It was built and checked on a Linux test machine: key handling, invite parsing, the 4-digit code (two simulated apps meeting through the real ntfy.sh board: Windows friend joins a Linux host, host says No, Windows host allows a friend and restarts the tunnel), the file-sharing page, the ping output parsing, the automatic reconnect logic, and the whole window logic with simulated clicks. The setup script (`Setup IPShare.ps1`) was parsed and its helper logic checked with PowerShell 7 on Linux, and its download links were checked against python.org and wireguard.com. It could not be run on a real Windows PC yet. The parts that touch Windows (Python and WireGuard installation, tunnel service, NAT / Internet Connection Sharing, UPnP port opening, the Windows ping command) follow the official commands, but they are not tried on real hardware here. If a step fails, read the setup window, the Activity box and `%APPDATA%\IPShare\error.log`.
