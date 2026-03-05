package main

import (
	"bufio"
	"flag"
	"fmt"
	"os"
	"path/filepath"
	"runtime"
	"strconv"
	"strings"
)

// --- GLOBAL CONFIG VARIABLES ---
var (
	appVersion   = "1.0.0" // Added OU Logic & Forensics
	query        = flag.String("query", "", "Gmail search query (example: 'subject:\\\"Your Account is Inactive\\\" from:malicious@domain.com')")
	destEmail    = flag.String("destination", "", "Email address to move messages TO (example: quarantine@domain.com)")
	adminEmail   = flag.String("admin", "", "Admin email to impersonate (Required and attempts to use gam.cfg for the admin_email attribute)")
	labelName    = flag.String("label", "", "Label to apply in destination mailbox (optional)")
	
	daysLookback = flag.Int("days", 7, "Search emails from the last N days (0 for all time)")
	maxMove      = flag.Int("max", 20, "Max messages to move per user")
	targetUser   = flag.String("user", "all", "Specific user(s) to scan (comma separated), or 'all'")
	
	// NEW: OU Logic (Mutually Exclusive)
	excludeOU    = flag.String("exclude-ou", "", "Skip users in this OU (recursive). e.g. /Archived")
	includeOU    = flag.String("include-ou", "", "ONLY scan users in this OU (recursive). e.g. /Staff")

	concurrency  = flag.Int("workers", 200, "Concurrent user scans (Default: 200)")
	
	// Reporting
	topReadLimit = flag.Int("top-reads", 50, "Number of users to show in 'Top Users who Read' list")
	
	// Revert Feature
	revertFile   = flag.String("revert", "", "Path to CSV log file to revert changes")

	// System
	authFile     = flag.String("auth", "", "Path to oauth2service.json (Required and attempts to use gam.cfg)")
	gamProfile   = flag.String("profile", "DEFAULT", "GAM profile section to use")
	gamCfgPath   = flag.String("gam-cfg", "", "Path to gam.cfg")
	proxyServer  = flag.String("proxy", "", "Force specific Proxy URL (Looks for HTTPS_PROXY environmental variable automatically)")
	dryRun       = flag.Bool("dry-run", false, "Scan only; no changes made")
	force        = flag.Bool("force", false, "Skip confirmation prompts")
	debug        = flag.Bool("debug", false, "Enable verbose logging")
	checkAccess  = flag.Bool("check-access", false, "Verify permissions (Requires -user flag to test access to account)")
	showVersion  = flag.Bool("version", false, "Show tool version")
	helpSyntax   = flag.Bool("help-syntax", false, "Show Gmail search operator cheat sheet")
)

type GamConfigData struct {
	AuthJsonPath string
	DefaultUser  string
}

// --- VALIDATION & DEFAULTS ---

func validateConfig() {
	// 1. OU Logic check
	if *excludeOU != "" && *includeOU != "" {
		fmt.Println("[ERROR] You cannot use --include-ou and --exclude-ou at the same time.")
		os.Exit(1)
	}

	// 2. Concurrency Safety
	if *concurrency < 1 {
		*concurrency = 1
	}

	// 3. Admin Email Check
	if *adminEmail == "" && !*checkAccess && *revertFile == "" {
		if *debug {
			fmt.Println("[CONFIG] Warning: No Admin Email provided. API calls may fail if Subject is not set.")
		}
	}
}

// --- WIZARD ---

func runWizard() {
	reader := bufio.NewReader(os.Stdin)
	printHeader()

	if *revertFile != "" { return }

	// 1. Destination
	for *destEmail == "" {
		fmt.Print("1. Destination Email (Quarantine): ")
		input, _ := reader.ReadString('\n')
		*destEmail = strings.TrimSpace(input)
	}

	// 2. Admin Email
	if *adminEmail == "" {
		fmt.Printf("2. Admin Email (for API Impersonation): ")
		input, _ := reader.ReadString('\n')
		*adminEmail = strings.TrimSpace(input)
		if *adminEmail == "" {
			fmt.Println("   [!] Warning: Admin email left blank.")
		}
	} else {
		fmt.Printf("2. Admin Email: %s (Loaded from Config)\n", *adminEmail)
	}

	// 3. Query
	for *query == "" {
		fmt.Print("3. Gmail Search Query (e.g. subject:\"Phishing\"): ")
		input, _ := reader.ReadString('\n')
		*query = strings.TrimSpace(input)
	}

	// 4. Date Filter
	fmt.Printf("4. Search Range (Default: %d days). Enter days or 0 for All Time: ", *daysLookback)
	input, _ := reader.ReadString('\n')
	input = strings.TrimSpace(input)
	if input != "" {
		if val, err := strconv.Atoi(input); err == nil {
			*daysLookback = val
		}
	}

	// 5. Max Messages
	fmt.Printf("5. Max messages to move per user (Default: %d): ", *maxMove)
	input, _ = reader.ReadString('\n')
	input = strings.TrimSpace(input)
	if input != "" {
		if val, err := strconv.Atoi(input); err == nil {
			*maxMove = val
		} 
	}

	// 6. User Scope & OU Logic
	if *targetUser == "all" {
		fmt.Println("6. Scope:")
		fmt.Print("   Scan ALL users? (Type 'y' for YES, otherwise enter specific emails): ")
		input, _ = reader.ReadString('\n')
		cleanInput := strings.TrimSpace(input)
		lowerInput := strings.ToLower(cleanInput)

		if lowerInput == "y" || lowerInput == "yes" {
			*targetUser = "all"
			
			// New Step: OU Filter
			if *includeOU == "" && *excludeOU == "" {
				fmt.Println("   [Optional] Organization Unit Filter:")
				fmt.Println("   - Enter path to INCLUDE (e.g. /Staff) - Only scans this OU")
				fmt.Println("   - Enter '!' + path to EXCLUDE (e.g. !/Archived) - Scans everything EXCEPT this OU")
				fmt.Print("   Enter filter or Press Enter to scan Root: ")
				ouInput, _ := reader.ReadString('\n')
				ouInput = strings.TrimSpace(ouInput)
				
				if strings.HasPrefix(ouInput, "!") {
					*excludeOU = strings.TrimPrefix(ouInput, "!")
					fmt.Printf("   >> Excluding: %s\n", *excludeOU)
				} else if ouInput != "" {
					*includeOU = ouInput
					fmt.Printf("   >> Including Only: %s\n", *includeOU)
				}
			}

		} else {
			if strings.Contains(cleanInput, "@") {
				*targetUser = cleanInput
			} else {
				for {
					fmt.Print("   Enter target email(s), comma separated: ")
					userList, _ := reader.ReadString('\n')
					userList = strings.TrimSpace(userList)
					if userList != "" {
						*targetUser = userList
						break
					}
				}
			}
		}
	}
	fmt.Println("\nConfiguration accepted. Starting...")
}

func printHeader() {
	fmt.Println("==========================================")
	fmt.Printf("   GMAIL QUARANTINE TOOL v%s\n", appVersion)
	fmt.Println("==========================================")
}

func printSearchHelp() {
	fmt.Println(`
==============================================================================
                       GMAIL SEARCH SYNTAX GUIDE
==============================================================================

[!] DATE LOGIC WARNING
    The tool defaults to scanning the last N days (controlled by --days).
    However, if you include 'after:', 'newer:', 'before:', or 'older:' in your 
    -query string, the --days flag is IGNORED. Your query takes precedence.

1. BOOLEAN LOGIC & BASICS
   • AND is default:  subject:A subject:B  =  (A AND B)
   • OR operator:     from:amy OR from:bob (Must be CAPITALIZED)
   • NOT operator:    -subject:test        (Minus sign excludes)
   • Exact Phrase:    "phishing email"     (Use quotes for exact match)
   • Grouping:        subject:(alert OR urgent)

2. COMMON OPERATORS
   • subject:text     Search words in subject line
   • from:email       Sender email or name
   • to:email         Recipient email
   • has:attachment   Only emails with files
   • filename:pdf     Specific file type (pdf, exe, zip, etc.)
   • is:unread        Only unread messages

3. ADVANCED / GRANULAR TARGETING (Recommended for Forensics)
   • rfc822msgid:id   Target a specific Message-ID (Fastest/Most Precise)
   • deliveredto:addr Useful if user has aliases or group forwarding
   • list:id          Search by mailing-list ID header
   • category:name    primary, social, promotions, updates, forums
   • +word            Force exact match of a word (e.g. +unicorn)

4. EFFICIENCY & SPEED TIPS
   • NARROW BY DATE:  Always use --days (or 'after:') to limit scan depth.
                      Scanning 'All Time' on large mailboxes is very slow.
   • AVOID BROAD:     Searching just 'invoice' scans the entire body text.
                      Use 'subject:invoice' or 'from:vendor' for speed.
   • MESSAGE-ID:      If you have the Header ID from a report, use 'rfc822msgid:'.
                      It is the "sniper rifle" of search queries.

5. EXAMPLES
   • Standard Phish:  from:bad-actor.com subject:"Urgent Request"
   • Broad Sweep:     "verify password" has:link -from:it-support@domain.com
   • Granular:        rfc822msgid:20250101.A5B6@mail.bad.com
   • Date Override:   subject:test after:2023-01-01 before:2023-01-31

==============================================================================`)
}

// --- CONFIG HELPERS ---

func findGamConfig() string {
	if *gamCfgPath != "" {
		abs, _ := filepath.Abs(*gamCfgPath)
		return abs
	}
	if env := os.Getenv("GAMCFGDIR"); env != "" {
		p := filepath.Join(env, "gam.cfg")
		if _, err := os.Stat(p); err == nil {
			abs, _ := filepath.Abs(p)
			return abs
		}
	}
	if _, err := os.Stat("gam.cfg"); err == nil {
		abs, _ := filepath.Abs("gam.cfg")
		return abs
	}
	home, _ := os.UserHomeDir()
	p := filepath.Join(home, ".gam", "gam.cfg")
	if _, err := os.Stat(p); err == nil {
		return p
	}
	if runtime.GOOS == "windows" {
		if _, err := os.Stat(`C:\GAM\gam.cfg`); err == nil {
			return `C:\GAM\gam.cfg`
		}
		if _, err := os.Stat(`C:\GAMWork\gam.cfg`); err == nil {
			return `C:\GAMWork\gam.cfg`
		}
	}
	return ""
}

func parseGamConfig(path string, section string) GamConfigData {
	data := GamConfigData{}
	absPath, err := filepath.Abs(path)
	if err == nil { path = absPath }

	file, err := os.Open(path)
	if err != nil { return data }
	defer file.Close()

	if section == "" { section = "DEFAULT" }
	baseDir := filepath.Dir(path)
	targetDir := baseDir 
	currentSection := ""
	configDir := ""

	scanner := bufio.NewScanner(file)
	for scanner.Scan() {
		line := strings.TrimSpace(scanner.Text())
		if line == "" || strings.HasPrefix(line, "#") { continue }
		if strings.HasPrefix(line, "[") && strings.HasSuffix(line, "]") {
			currentSection = line[1 : len(line)-1]
			continue
		}
		if strings.EqualFold(currentSection, section) {
			parts := strings.SplitN(line, "=", 2)
			if len(parts) == 2 {
				key := strings.TrimSpace(parts[0])
				val := strings.TrimSpace(parts[1])
				if key == "config_dir" && val != "" { configDir = val }
				if (key == "user" || key == "admin_email") && val != "" { data.DefaultUser = val }
			}
		}
	}
	if configDir != "" {
		if filepath.IsAbs(configDir) { targetDir = configDir } else { targetDir = filepath.Join(baseDir, configDir) }
	}
	data.AuthJsonPath = filepath.Join(targetDir, "oauth2service.json")
	return data
}

func resolveAuthPath(configAuthPath string) string {
	if *authFile != "" { return *authFile }
	if configAuthPath != "" {
		if _, err := os.Stat(configAuthPath); err == nil { return configAuthPath }
	}
	if _, err := os.Stat("oauth2service.json"); err == nil { return "oauth2service.json" }
	home, _ := os.UserHomeDir()
	stdPath := filepath.Join(home, ".gam", "oauth2service.json")
	if runtime.GOOS == "windows" {
		paths := []string{`C:\GAM\oauth2service.json`, `C:\GAMWork\oauth2service.json`}
		for _, p := range paths {
			if _, err := os.Stat(p); err == nil { return p }
		}
	} else {
		if _, err := os.Stat(stdPath); err == nil { return stdPath }
	}
	return "oauth2service.json"
}

func getGamSections(path string) []string {
	var sections []string
	f, err := os.Open(path)
	if err != nil { return nil }
	defer f.Close()
	scanner := bufio.NewScanner(f)
	for scanner.Scan() {
		line := strings.TrimSpace(scanner.Text())
		if strings.HasPrefix(line, "[") && strings.HasSuffix(line, "]") {
			s := line[1:len(line)-1]
			if s != "DEFAULT" && s != "ga" {
				sections = append(sections, s)
			}
		}
	}
	return sections
}