
# 🛡️ NetPrivacy

### Your Network. Your Privacy.

![PHP](https://img.shields.io/badge/PHP-8.2%2B-777BB4?style=for-the-badge&logo=php&logoColor=white)
![License](https://img.shields.io/badge/License-MIT-green?style=for-the-badge)
![Version](https://img.shields.io/badge/Version-3.2-blue?style=for-the-badge)
![Cybersecurity](https://img.shields.io/badge/Cybersecurity-Privacy-00C853?style=for-the-badge)
![Open Source](https://img.shields.io/badge/Open%20Source-Yes-orange?style=for-the-badge)
![AI Assisted](https://img.shields.io/badge/AI%20Assisted-ChatGPT-10A37F?style=for-the-badge&logo=openai&logoColor=white)
![Developer](https://img.shields.io/badge/Developer-Maloy%20Roy%20Orko-blue?style=for-the-badge)

**Developed By [Maloy Roy Orko](https://www.linkedin.com/in/maloyroyorko/) with AI Assistance.**

---

## 🌐 Live Demo

### [🚀 Launch NetPrivacy](https://netprivacy.kesug.com/)

![NetPrivacy Preview](preview.png)

---

## 📖 About NetPrivacy

NetPrivacy is an open-source, PHP-based IP intelligence and browser privacy diagnostic toolkit designed to help users understand the information exposed by their internet connections and web browsers.

Powered by the FindIP API, NetPrivacy combines IP geolocation, network intelligence, risk assessment, DNS leak testing, WebRTC exposure detection and browser diagnostics into a unified cybersecurity dashboard.

The application is lightweight, responsive and requires no database. Its core functionality is integrated into a single PHP file.

## ✨ Key Features

| Feature | Availability |
|---|---|
| Public IP Detection | ✅ |
| IPv4 and IPv6 Support | ✅ |
| IP Geolocation | ✅ |
| ISP and ASN Intelligence | ✅ |
| VPN Detection | ✅ |
| Proxy Detection | ✅ |
| Tor Detection | ✅ |
| Malicious IP Indicators | ✅ |
| Hosting Detection | ✅ |
| IP Risk Assessment | ✅ |
| Browser Diagnostics | ✅ |
| DNS Leak Testing | ✅ |
| WebRTC Exposure Testing | ✅ |
| Raw API Response | ✅ |
| Responsive Dark Interface | ✅ |
| Database-Free Architecture | ✅ |

## 🌍 IP Intelligence

NetPrivacy integrates the FindIP API to provide detailed information about a user's public IP address.

- Public IPv4 and IPv6 detection
- Multiple fallback IP detection providers
- Country and country code
- City and region
- Continent information
- Postal code
- Latitude and longitude
- Geolocation accuracy radius
- Registered country
- Internet Service Provider (ISP)
- Autonomous System Number (ASN)
- Autonomous system organization
- Network organization
- Connection type
- Timezone information
- Complete raw API response

## 🔐 Security and Risk Intelligence

NetPrivacy displays network classifications and security indicators provided by FindIP.

- VPN detection
- Proxy detection
- Tor detection
- Anonymous relay detection
- Hosting and data center detection
- Malicious IP indicators
- Network service classification
- Public DNS detection
- DNS-over-HTTPS service classification
- Network scanner indicators
- Risk score from 0 to 100
- Risk level and verdict
- Threat categories
- Confidence scores
- Evidence and signal counts
- First-seen and last-seen information

These classifications are third-party intelligence signals, not definitive evidence of malicious activity.

## 🖥️ Browser and Device Diagnostics

NetPrivacy provides information reported by the user's browser.

- Browser name and version
- Operating system
- Device type
- User agent
- Screen resolution
- Browser viewport
- Device pixel ratio
- Color depth
- Logical CPU threads
- Reported device memory
- Browser language
- Preferred languages
- Browser timezone
- UTC offset
- Cookie availability
- Do Not Track status
- Global Privacy Control status
- Secure context detection
- WebRTC support
- Online connection status

Browser diagnostics are processed locally within the user's browser.

## 📡 DNS Leak Testing

NetPrivacy integrates DNS resolver testing through bash.ws to help users examine their DNS configuration.

- Recursive DNS resolver discovery
- Resolver IP addresses
- DNS provider identification
- Autonomous System Number
- Resolver country
- Resolver city and region
- VPN and DNS configuration assessment

Users can compare observed DNS resolvers with their expected VPN or DNS provider.

An unexpected resolver does not automatically establish a DNS leak.

## 🔎 WebRTC Exposure Testing

NetPrivacy uses WebRTC and STUN-based diagnostics to examine network address exposure.

- ICE candidate inspection
- Public address discovery
- Local address exposure detection
- mDNS candidate detection
- IPv4 and IPv6 awareness
- Public IP comparison
- ICE candidate protocol identification

No camera or microphone permissions are required.

Incomplete or unsuccessful WebRTC tests are reported as inconclusive rather than leak-free.

## 🎨 User Interface

- Modern cybersecurity-inspired dark theme
- Responsive desktop and mobile layout
- Structured IP intelligence dashboard
- Risk score visualization
- Security status indicators
- One-click privacy diagnostics
- Expandable raw JSON response
- Custom SVG favicon
- Custom 404 error page
- SEO metadata
- Open Graph metadata
- Social media preview support
- Developer attribution

## 🛠️ Technologies Used

| Technology | Purpose |
|---|---|
| PHP 8.2+ | Backend development |
| HTML5 | Application structure |
| CSS3 | Interface and responsive design |
| JavaScript | Browser and network diagnostics |
| FindIP API | IP geolocation and risk intelligence |
| ipify | Public IP discovery |
| icanhazip | Alternative IP discovery |
| AWS Check IP | Server-side IP fallback |
| bash.ws | DNS resolver testing |
| WebRTC | Browser network diagnostics |
| STUN | ICE candidate discovery |
| ChatGPT | AI-assisted development |

## 🏗️ Application Architecture

```text
                   User Browser
                        |
                   NetPrivacy
                        |
          +-------------+-------------+
          |             |             |
       PHP Backend   JavaScript    Interface
          |             |             |
       FindIP API    Browser Info   Dashboard
          |          WebRTC Test    Risk Cards
       IP Data       DNS Test       Raw JSON
          |
     Network Intelligence
```

NetPrivacy performs user-initiated network diagnostics through its PHP backend and browser-side JavaScript.

API credentials remain server-side, while browser diagnostics are displayed locally.

## 📂 Project Structure

```text
NetPrivacy/
├── index.php
├── preview.png
├── 404.html
├── robots.txt
├── sitemap.xml
├── .htaccess
├── .gitignore
├── README.md
└── LICENSE
```

The core application is integrated into `index.php`, including PHP, HTML, CSS and JavaScript.

Supporting files provide social previews, search engine configuration and custom error handling.

## ⚙️ Installation

### Requirements

- PHP 8.2 or newer
- PHP cURL extension
- Internet connectivity
- FindIP API token
- Modern web browser

### Step 1 — Clone the Repository

```bash
git clone https://github.com/YOUR_USERNAME/NetPrivacy.git
cd NetPrivacy
```

Alternatively, download the repository as a ZIP file and extract it.

### Step 2 — Install Dependencies

For Debian, Ubuntu or Kali Linux:

```bash
sudo apt update
sudo apt install php php-curl -y
```

Verify PHP installation:

```bash
php -v
```

### Step 3 — Obtain a FindIP API Token

Visit:

https://findip.net/

Create an account and obtain your API token from the dashboard.

### Step 4 — Configure the API Token

Configure your API token using an environment variable.

```bash
export FINDIP_TOKEN="YOUR_API_TOKEN"
```

For Windows PowerShell:

```powershell
$env:FINDIP_TOKEN="YOUR_API_TOKEN"
```

Ensure the PHP application reads the environment variable using:

```php
getenv('FINDIP_TOKEN')
```

Never expose your API token in client-side JavaScript or a public GitHub repository.

### Step 5 — Start the Application

```bash
php -S 127.0.0.1:8080
```

Open your browser and navigate to:

```text
http://127.0.0.1:8080/
```

NetPrivacy is now available locally.

## ☁️ Deployment

NetPrivacy can be deployed on PHP-compatible web hosting services.

1. Upload the application files to the hosting document root.
2. Enable PHP 8.2 or newer.
3. Enable the PHP cURL extension.
4. Configure the FindIP API token securely.
5. Enable HTTPS.
6. Verify external API connectivity.
7. Configure rate limiting and appropriate server security settings.

### Custom 404 Page

Add the following configuration to `.htaccess` on compatible Apache hosting:

```apache
ErrorDocument 404 /404.html
```

### Live Deployment

https://netprivacy.kesug.com/

Some free hosting providers restrict automated crawlers and external API requests. These restrictions may affect social media previews, search engine tools or diagnostic functionality.

## 🔒 Privacy and Security

NetPrivacy is designed for transparent, user-initiated privacy diagnostics.

- No application-side visitor database
- No stored diagnostic reports
- No application-side tracking identifiers
- No camera or microphone access
- Local browser diagnostics
- Server-side API credential management
- User-initiated external diagnostic requests

External services may receive the network information required to perform their respective tests.

Hosting providers may retain standard server access logs.

IP geolocation is approximate and should not be used to determine an individual's exact physical location.

## 🐛 Known Limitations

- IP geolocation accuracy depends on the provider.
- VPN and proxy classifications may contain inaccuracies.
- Browser privacy settings may restrict certain diagnostic APIs.
- Browser extensions may block external requests.
- DNS tests depend on external resolver-observation services.
- WebRTC may conceal addresses using mDNS.
- IPv4 and IPv6 connections may use different network paths.
- Free hosting restrictions may affect functionality.
- Social media crawlers may be blocked by hosting security systems.
- External API availability is not guaranteed.

A failed diagnostic test does not establish that a connection is secure or leak-free.

## ⚠️ Disclaimer

NetPrivacy is intended for educational purposes, cybersecurity awareness, personal privacy assessment and legitimate network diagnostics.

The application does not guarantee anonymity, online safety or complete protection against privacy leaks.

Information provided by third-party intelligence services may be incomplete, inaccurate or outdated.

Users are responsible for interpreting diagnostic results appropriately and using the application in compliance with applicable laws and service terms.

The developer is not responsible for misuse of the application or decisions based solely on its diagnostic results.

## 🗺️ Roadmap

- [ ] Additional IP intelligence providers
- [ ] Improved IPv6 diagnostics
- [ ] Additional DNS testing providers
- [ ] Exportable privacy reports
- [ ] Downloadable JSON reports
- [ ] Connection latency diagnostics
- [ ] Improved mobile interface
- [ ] Accessibility improvements
- [ ] Multilingual support
- [ ] Light and dark theme switching
- [ ] Automated application testing
- [ ] Docker deployment support
- [ ] Progressive Web App support

## 🤝 Contributing

Contributions, suggestions, improvements and bug reports are welcome.

1. Fork the repository.
2. Create a new feature branch.

```bash
git checkout -b feature/your-feature
```

3. Commit your changes.

```bash
git commit -m "Add new feature"
```

4. Push your branch.

```bash
git push origin feature/your-feature
```

5. Open a pull request.

Please do not include private API tokens, sensitive network information or personal diagnostic data in public contributions.

## 🛡️ Security Reporting

If you discover a security vulnerability in NetPrivacy, please report it privately to the developer before publishing technical details.

Responsible disclosure is encouraged.

## 👨‍💻 Developer & Credits

### Maloy Roy Orko

**Project Creator & Developer**

NetPrivacy was conceptualized and developed under the direction of Maloy Roy Orko with AI-assisted development using OpenAI's ChatGPT.

The project combines human-led planning, feature selection, testing and development decisions with AI-assisted implementation and technical improvements.

### 🤖 AI Assistance

OpenAI ChatGPT assisted with:

- Application architecture
- PHP backend implementation
- JavaScript development
- HTML and CSS implementation
- UI/UX design
- API integration
- Debugging and code improvements
- Security and privacy considerations
- Error handling
- Technical documentation
- GitHub README preparation

AI-generated contributions should be reviewed and tested before production deployment.

The project is independently developed and is not an official OpenAI product.

### 🔗 Connect With Me

[![LinkedIn](https://img.shields.io/badge/LinkedIn-Maloy%20Roy%20Orko-0077B5?style=for-the-badge&logo=linkedin&logoColor=white)](https://www.linkedin.com/in/maloyroyorko/)

[![Website](https://img.shields.io/badge/Website-Web%20Security%20Insights-00C853?style=for-the-badge&logo=googlechrome&logoColor=white)](https://www.websecurityinsights.my.id/)

[![Live Demo](https://img.shields.io/badge/Live%20Demo-NetPrivacy-00E5A0?style=for-the-badge&logo=googlechrome&logoColor=white)](https://netprivacy.kesug.com/)

[![ChatGPT](https://img.shields.io/badge/AI%20Assistance-ChatGPT-10A37F?style=for-the-badge&logo=openai&logoColor=white)](https://chatgpt.com/)

## 🙏 Acknowledgements

Special thanks to:

- [FindIP](https://findip.net/) — IP geolocation and risk intelligence
- [ipify](https://www.ipify.org/) — Public IP discovery
- [bash.ws](https://bash.ws/) — DNS resolver diagnostics
- [icanhazip](https://icanhazip.com/) — Alternative IP discovery
- [WebRTC](https://webrtc.org/) — Browser networking technology
- [PHP](https://www.php.net/) — Backend development
- [OpenAI ChatGPT](https://chatgpt.com/) — AI-assisted development
- The open-source and cybersecurity communities

## 📜 License

This project is licensed under the MIT License.

See the [LICENSE](LICENSE) file for details.

Third-party APIs and services remain subject to their respective terms and conditions.

## ⭐ Support the Project

If you find NetPrivacy useful:

- Star this repository
- Share the project
- Report bugs
- Suggest new features
- Contribute improvements

Your support helps improve NetPrivacy.

---

<div align="center">

### 🛡️ NetPrivacy

**Your Network. Your Privacy.**

**Developed By Maloy Roy Orko with AI Assistance.**

[Live Website](https://netprivacy.kesug.com/) • [LinkedIn](https://www.linkedin.com/in/maloyroyorko/) • [Web Security Insights](https://www.websecurityinsights.my.id/)

**Copyright © 2026 Maloy Roy Orko**

</div>
