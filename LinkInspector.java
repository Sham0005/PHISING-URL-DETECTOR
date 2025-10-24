
import java.io.*;
import java.net.*;
import java.nio.charset.StandardCharsets;
import java.util.*;
import java.util.regex.*;


public class LinkInspector {

   
    private static final Set<String> COMMON_SHORTENERS = new HashSet<>(Arrays.asList(
            "bit.ly", "t.co", "tinyurl.com", "goo.gl", "ow.ly", "is.gd", "u.to", "buff.ly",
            "adf.ly", "shorturl.at", "bitly.com"
    ));

   
    private static final Set<String> RISKY_TLDS = new HashSet<>(Arrays.asList(
            "xyz","top","info","pw","club","gq","tk","ml","ga","cf"
    ));

  
    private static final Set<String> SUSPICIOUS_KEYWORDS = new HashSet<>(Arrays.asList(
            "login","signin","verify","secure","account","update","confirm","password","bank","paypal","gift"
    ));

    
    private static final Pattern MD_LINK = Pattern.compile("\\[([^\\]]+)]\\(([^)]+)\\)");
   
    private static final Pattern PLAIN_URL = Pattern.compile("(https?://[^\\s)]+)");

    private final boolean doNetwork;

    public LinkInspector(boolean doNetwork) {
        this.doNetwork = doNetwork;
    }

    public static void main(String[] args) throws Exception {
        boolean network = false;
        for (String a : args) if ("--network".equalsIgnoreCase(a) || "-n".equalsIgnoreCase(a)) network = true;

        LinkInspector inspector = new LinkInspector(network);

       
        System.out.println("Paste the message containing the link(s). End with an empty line:");
        BufferedReader in = new BufferedReader(new InputStreamReader(System.in, StandardCharsets.UTF_8));
        StringBuilder sb = new StringBuilder();
        while (true) {
            String line = in.readLine();
            if (line == null || line.trim().isEmpty()) break;
            sb.append(line).append("\n");
        }
        String message = sb.toString().trim();
        if (message.isEmpty()) {
            System.out.println("No input provided. Exiting.");
            return;
        }

        List<LinkContext> links = inspector.extractLinks(message);
        if (links.isEmpty()) {
            System.out.println("No links found in the message.");
            return;
        }

        for (int i = 0; i < links.size(); i++) {
            LinkContext lc = links.get(i);
            System.out.printf("\n=== Link %d of %d ===%n", i + 1, links.size());
            inspector.analyzeAndPrint(lc);
        }
    }

  
    public List<LinkContext> extractLinks(String message) {
        List<LinkContext> out = new ArrayList<>();
        Set<Integer> occupied = new HashSet<>();

        Matcher md = MD_LINK.matcher(message);
        while (md.find()) {
            String text = md.group(1).trim();
            String href = md.group(2).trim();
            out.add(new LinkContext(text, href, md.start(), md.end()));
            for (int p = md.start(); p < md.end(); p++) occupied.add(p);
        }

        Matcher pu = PLAIN_URL.matcher(message);
        while (pu.find()) {
            boolean inside = false;
            for (int p = pu.start(); p < pu.end(); p++) if (occupied.contains(p)) { inside = true; break; }
            if (inside) continue;
            String url = pu.group(1).trim();
            out.add(new LinkContext(url, url, pu.start(), pu.end()));
        }

        return out;
    }

 

    public void analyzeAndPrint(LinkContext lc) {
        System.out.println("Visible text: " + lc.text);
        System.out.println("Href: " + lc.href);

   
        String textHost = extractHostSafe(lc.text);
        String hrefHost = extractHostSafe(lc.href);

        System.out.println("Visible host (parsed): " + (textHost == null ? "(none)" : textHost));
        System.out.println("Href host (parsed): " + (hrefHost == null ? "(none)" : hrefHost));

        LinkReport report = new LinkReport();
        report.link = lc;

      
        String brand = findBrandMention(lc.text);
        if (brand != null) {
            report.brandMention = brand;
            if (hrefHost == null || !hrefHost.contains(brand.toLowerCase())) {
                report.addReason("brand_mismatch", 25, "Visible text mentions '" + brand + "' but link points elsewhere");
            } else {
                report.addReason("brand_match", -10, "Visible text and href contain the same brand");
            }
        }

      
        if (hrefHost != null && COMMON_SHORTENERS.contains(hrefHost)) {
            report.addReason("shortener_detected", 20, "Href uses a URL shortener (" + hrefHost + ")");
        }

       
        if (hrefHost != null && textHost != null && !hrefHost.equalsIgnoreCase(textHost)) {
          
            if (looksLikeDomain(textHost)) {
              
                report.addReason("text_domain_differs_from_href", 30, "Visible domain differs from the link's host");
            }
        }

      
        String hrefLower = lc.href.toLowerCase();
        int kwCount = 0;
        for (String k : SUSPICIOUS_KEYWORDS) {
            if (hrefLower.contains(k)) {
                kwCount++;
                report.addReason("keyword_" + k, 6, "Href contains suspicious token '" + k + "'");
            }
        }
        if (kwCount > 0) report.addReason("suspicious_keywords_count", 0, "Found " + kwCount + " suspicious tokens (summed above)");

       
        if (hrefHost != null) {
            String tld = getTld(hrefHost);
            if (tld != null && RISKY_TLDS.contains(tld)) {
                report.addReason("risky_tld", 12, "Href host uses risky TLD: ." + tld);
            }
        }

        
        if (lc.href.contains("@")) report.addReason("contains_at", 20, "'@' found in href (often used to obfuscate)");
        if (IPV4.matcher(lc.href).find()) report.addReason("contains_ip", 20, "An IP address appears in the URL");

       
        String finalUrl = lc.href;
        if (doNetwork && hrefHost != null) {
           
            boolean wantExpand = COMMON_SHORTENERS.contains(hrefHost) || report.score() >= 20;
            if (wantExpand) {
                try {
                    System.out.println("Expanding URL (following redirects)...");
                    String expanded = expandUrl(finalUrl, 10, 5000);
                    if (expanded != null && !expanded.equalsIgnoreCase(finalUrl)) {
                        report.addReason("expanded_url", -2, "Expanded to: " + expanded);
                        finalUrl = expanded;
                        System.out.println(" -> expanded to: " + finalUrl);
                    } else {
                        System.out.println(" -> no redirects or expansion returned same URL");
                    }
                } catch (Exception e) {
                    report.addReason("expand_failed", 0, "Could not expand URL: " + e.getMessage());
                    System.out.println("Expansion failed: " + e.getMessage());
                }
            } else {
                System.out.println("Network expansion skipped (no shortener and low suspicion).");
            }
        } else if (!doNetwork) {
            System.out.println("Network checks disabled (run with --network to enable expansion and WHOIS).");
        }

       
        String finalHost = extractHostSafe(finalUrl);
        report.finalHost = finalHost;
        if (finalHost != null && textHost != null && looksLikeDomain(textHost) && !finalHost.equalsIgnoreCase(textHost)) {
            report.addReason("final_host_differs", 20, "After expansion, final host differs from visible domain (" + textHost + " != " + finalHost + ")");
        }

       
        if (doNetwork && finalHost != null) {
            try {
                System.out.println("Performing lightweight WHOIS for " + finalHost + "...");
                String whois = whoisLookup(finalHost, 5000);
                if (whois != null && !whois.isEmpty()) {
                   
                    String lowerWhois = whois.toLowerCase();
                    if (lowerWhois.contains("creation date") || lowerWhois.contains("created on") || lowerWhois.contains("registered on")) {
                        report.addReason("whois_info", -2, "WHOIS returned info (domain has registration data)");
                    } else {
                        report.addReason("whois_no_dates", 6, "WHOIS returned but no clear creation date found (might be new or privacy-protected)");
                    }
                } else {
                    report.addReason("whois_empty", 6, "WHOIS returned empty result");
                }
            } catch (Exception e) {
                report.addReason("whois_failed", 0, "WHOIS lookup failed: " + e.getMessage());
            }
        }

       
        int score = report.score();
        String verdict;
        if (score >= 70) verdict = "HIGH RISK (Likely Phishing)";
        else if (score >= 40) verdict = "MEDIUM RISK (Suspicious)";
        else verdict = "LOW RISK (Likely Legit)";

      
        System.out.println("\n--- Verdict ---");
        System.out.println("Score: " + score + " / 100");
        System.out.println("Verdict: " + verdict);

        System.out.println("\nReasons (top contributors):");
        for (Map.Entry<String, Reason> e : report.reasons.entrySet()) {
            Reason r = e.getValue();
            System.out.printf(" - %s: %s (score %+d)%n", r.code, r.message, r.points);
        }

        System.out.println("\nSuggested actions:");
        if (score >= 70) {
            System.out.println(" - Do NOT click. Delete or block the message.");
            System.out.println(" - If sender claims to be known, confirm via a separate channel (call/SMS).");
            System.out.println(" - If you already clicked and gave credentials, change passwords immediately and enable 2FA.");
        } else if (score >= 40) {
            System.out.println(" - Be cautious. Expand the short URL (use a known expander) and scan the final URL on VirusTotal.");
            System.out.println(" - Do not provide credentials without verifying the domain.");
        } else {
            System.out.println(" - Looks OK, but hover the link and verify the href host matches the brand before clicking.");
        }
    }

  
    private static final Pattern HOST_FROM_URL = Pattern.compile("^(?:https?://)?([^/\\s:]+)", Pattern.CASE_INSENSITIVE);
    private static final Pattern DOMAIN_LIKE = Pattern.compile("([a-z0-9\\-]+\\.)+[a-z]{2,}", Pattern.CASE_INSENSITIVE);
    private static final Pattern IPV4 = Pattern.compile("\\b\\d{1,3}(?:\\.\\d{1,3}){3}\\b");

    private static String extractHostSafe(String possible) {
        if (possible == null) return null;
      
        try {
            URI u = new URI(possible);
            String host = u.getHost();
            if (host != null) return host.toLowerCase();
        } catch (URISyntaxException ignored) {}
     
        Matcher m = HOST_FROM_URL.matcher(possible.trim());
        if (m.find()) {
            return m.group(1).toLowerCase();
        }
        return null;
    }

    private static boolean looksLikeDomain(String s) {
        if (s == null) return false;
        return DOMAIN_LIKE.matcher(s).find();
    }

    private static String getTld(String host) {
        if (host == null) return null;
        String[] p = host.split("\\.");
        if (p.length == 0) return null;
        return p[p.length - 1].toLowerCase();
    }

    private static String findBrandMention(String text) {
        if (text == null) return null;
        String lower = text.toLowerCase();
        String[] wellKnown = { "steam", "paypal", "google", "github", "amazon", "microsoft", "facebook", "apple" };
        for (String b : wellKnown) {
            if (lower.contains(b)) return b;
        }
      
        Matcher m = DOMAIN_LIKE.matcher(text.toLowerCase());
        if (m.find()) {
            String domain = m.group();
           
            String[] parts = domain.split("\\.");
            return parts.length > 0 ? parts[0] : domain;
        }
        return null;
    }

    public static String expandUrl(String url, int maxRedirects, int timeoutMs) throws IOException {
        String current = url;
        int redirects = 0;
        while (redirects < maxRedirects) {
            URL u = new URL(current);
            HttpURLConnection conn = (HttpURLConnection) u.openConnection();
            conn.setInstanceFollowRedirects(false); // handle ourselves
            conn.setConnectTimeout(timeoutMs);
            conn.setReadTimeout(timeoutMs);
            conn.setRequestMethod("HEAD");
            conn.setRequestProperty("User-Agent", "LinkInspector/1.0");
            conn.connect();
            int code = conn.getResponseCode();
         
            if (code >= 300 && code < 400) {
                String loc = conn.getHeaderField("Location");
                if (loc == null) return current;
              
                URL base = new URL(current);
                URL next = new URL(base, loc);
                String nextUrl = next.toExternalForm();
                if (nextUrl.equalsIgnoreCase(current)) return current;
                current = nextUrl;
                redirects++;
                continue;
            }
          
            if (code == HttpURLConnection.HTTP_BAD_METHOD || code == HttpURLConnection.HTTP_FORBIDDEN || code == HttpURLConnection.HTTP_UNAVAILABLE) {
                conn.disconnect();
                conn = (HttpURLConnection) u.openConnection();
                conn.setInstanceFollowRedirects(false);
                conn.setConnectTimeout(timeoutMs);
                conn.setReadTimeout(timeoutMs);
                conn.setRequestMethod("GET");
                conn.setRequestProperty("User-Agent", "LinkInspector/1.0");
                conn.connect();
                code = conn.getResponseCode();
                if (code >= 300 && code < 400) {
                    String loc = conn.getHeaderField("Location");
                    if (loc == null) return current;
                    URL base = new URL(current);
                    URL next = new URL(base, loc);
                    String nextUrl = next.toExternalForm();
                    if (nextUrl.equalsIgnoreCase(current)) return current;
                    current = nextUrl;
                    redirects++;
                    continue;
                }
            }
          
            conn.disconnect();
            return current;
        }
        return current;
    }

    public static String whoisLookup(String host, int timeoutMs) throws IOException {
        String whoisHost = "whois.iana.org";
        String tld = getTld(host);
        if (tld == null) return "";
       
        String ianaReply = whoisQuery(whoisHost, tld, timeoutMs);
        String whoisServer = null;
      
        BufferedReader r = new BufferedReader(new StringReader(ianaReply));
        String line;
        while ((line = r.readLine()) != null) {
            line = line.toLowerCase();
            if (line.startsWith("whois:") || line.startsWith("refer:")) {
                String[] parts = line.split(":", 2);
                if (parts.length > 1) {
                    whoisServer = parts[1].trim();
                    break;
                }
            }
        }
        if (whoisServer == null) {
            whoisServer = tld + ".whois-servers.net"; 
        }
        return whoisQuery(whoisServer, host, timeoutMs);
    }

    private static String whoisQuery(String server, String query, int timeoutMs) throws IOException {
        try (Socket socket = new Socket()) {
            socket.connect(new InetSocketAddress(server, 43), timeoutMs);
            socket.setSoTimeout(timeoutMs);
            try (OutputStream out = socket.getOutputStream(); InputStream in = socket.getInputStream()) {
                out.write((query + "\r\n").getBytes(StandardCharsets.UTF_8));
                out.flush();
                ByteArrayOutputStream baos = new ByteArrayOutputStream();
                byte[] buf = new byte[4096];
                int read;
                while ((read = in.read(buf)) != -1) {
                    baos.write(buf, 0, read);
                }
                return baos.toString(StandardCharsets.UTF_8);
            }
        } catch (IOException e) {
           
            throw new IOException("WHOIS failed for " + query + " via " + server + ": " + e.getMessage(), e);
        }
    }

  
    private static class LinkContext {
        final String text;
        final String href;
        final int start, end;
        LinkContext(String text, String href, int start, int end) {
            this.text = text;
            this.href = href;
            this.start = start;
            this.end = end;
        }
    }

    private static class LinkReport {
        LinkContext link;
        String brandMention;
        String finalHost;
        Map<String, Reason> reasons = new LinkedHashMap<>();

        void addReason(String code, int points, String message) {
            reasons.put(code, new Reason(code, points, message));
        }

        int score() {
            int s = 0;
            for (Reason r : reasons.values()) s += r.points;
            // Normalize to 0..100
            if (s < 0) s = Math.max(-100, s);
            s = Math.max(0, Math.min(100, s));
            return s;
        }
    }

    private static class Reason {
        final String code;
        final int points;
        final String message;
        Reason(String code, int points, String message) {
            this.code = code;
            this.points = points;
            this.message = message;
        }
    }
}

