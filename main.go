package main

import (
	"bufio"
	"context"
	"crypto/tls"
	"encoding/json"
	"flag"
	"fmt"
	"log"
	"net/http"
	"net/url"
	"os"
	"path/filepath"
	"sort"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"golang.org/x/oauth2"
	"golang.org/x/oauth2/google"
	"golang.org/x/oauth2/jwt"
	admin "google.golang.org/api/admin/directory/v1"
	gmail "google.golang.org/api/gmail/v1"
	"google.golang.org/api/option"
)

// Helper struct for JSON parsing
type ServiceAccountFile struct {
	Type        string `json:"type"`
	ProjectID   string `json:"project_id"`
	ClientEmail string `json:"client_email"`
	ClientID    string `json:"client_id"`
}

type ScanResult struct {
	UserEmail  string
	MessageIDs []string
}

// Stats Aggregation for Forensics
type ForensicSummary struct {
	TotalMoves    int
	ReadCount     int
	UnreadCount   int
	SpamCount     int
	TrashCount    int
	Senders       map[string]int
	Subjects      map[string]int
	MessageIDs    map[string]int 
	UserReadCounts map[string]int // NEW: Tracks who read the email
}

var finalAdminUser string

func main() {
	// --- ROBUST DEBUG PRINTING ---
	// We check raw args manually BEFORE flag.Parse() so we can see output
	// even if the flag parser chokes on a bad query string.
	showDebug := false
	for _, arg := range os.Args {
		if arg == "-debug" || arg == "--debug" { showDebug = true; break }
	}

	if showDebug {
		fmt.Println("--- DEBUG: RAW ARGUMENTS RECEIVED ---")
		for i, arg := range os.Args { fmt.Printf("   [%d]: %s\n", i, arg) }
		fmt.Println("-------------------------------------")
		fmt.Println(">> NOTE: If you see your query split across multiple lines above,")
		fmt.Println(">> you have a shell quoting issue. Use backslashes: subject:\\\"text\\\"")
		fmt.Println("-------------------------------------")
	}
	
	// --- CUSTOM HELP MESSAGE ---
	flag.Usage = func() {
		// Get just the executable name (removes the full path)
		exeName := filepath.Base(os.Args[0])

		fmt.Fprintf(os.Stderr, "Gmail Quarantine Tool v%s\n", appVersion)
		fmt.Fprintf(os.Stderr, "\nUsage:\n  %s [flags]\n", exeName)
		fmt.Fprintf(os.Stderr, "\n  * NOTE: Running without any arguments launches the Interactive Wizard.\n\n")
		fmt.Fprintf(os.Stderr, "Flags:\n")
		flag.PrintDefaults()
	}

	flag.Parse()
	
	flag.Parse()
	defer closeLog()

	// --- NEW: DETECT BROKEN FLAGS AUTOMATICALLY ---
	// Since this tool ONLY uses flags, any "leftover" arguments mean 
	// the parser broke early (usually due to bad quoting in the query).													  
	if flag.NArg() > 0 {
		fmt.Println("\n!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!")
		fmt.Println(" [!] CRITICAL WARNING: ARGUMENT PARSING STOPPED EARLY")
		fmt.Println("!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!")
		fmt.Printf(" The tool stopped reading flags at this word: [%s]\n", flag.Arg(0))
		fmt.Println(" This means your command line syntax is broken.")
		fmt.Println("")
		fmt.Println(" CAUSE: You likely have spaces in a quote without escaping them.")
		fmt.Println("        PowerShell example:  -query 'subject:\"my text\"'  -> BROKEN")
		fmt.Println("        PowerShell fix:      -query 'subject:\\\"my text\\\"' -> FIXED")
		fmt.Println("")
		fmt.Println(" RESULT: Any flags after this point (like -debug, -dry-run, etc.)")
		fmt.Println("         were IGNORED by the tool.")				 
		fmt.Println("!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!\n")
		
		// Optional: You might want to exit here to prevent running with bad settings
		os.Exit(1)  
	}

	startTime := time.Now()

	if *showVersion {
		fmt.Printf("Gmail Quarantine Tool v%s\n", appVersion)
		return
	}
	if *helpSyntax {
		printSearchHelp()
		return
	}

	// --- CONFIG & AUTH LOAD ---
	cfgPath := findGamConfig()
	var availableProfiles []string
	if cfgPath != "" { availableProfiles = getGamSections(cfgPath) }

	isWizard := (*query == "" || *destEmail == "") && *revertFile == "" && !*checkAccess

	if *gamProfile == "" && len(availableProfiles) > 0 {
		*gamProfile = "DEFAULT"
		if isWizard && len(availableProfiles) > 1 {
			printHeader()
			fmt.Println("Multiple GAM configurations found.")
			for i, p := range availableProfiles {
				fmt.Printf("[%d] %s\n", i+1, p)
			}
			fmt.Print("\nSelect Workspace Profile (Enter number, or Enter for Default): ")
			reader := bufio.NewReader(os.Stdin)
			input, _ := reader.ReadString('\n')
			input = strings.TrimSpace(input)
			if input != "" {
				idx, err := strconv.Atoi(input)
				if err == nil && idx > 0 && idx <= len(availableProfiles) {
					*gamProfile = availableProfiles[idx-1]
				}
			}
		}
	} else if *gamProfile == "" {
		*gamProfile = "DEFAULT"
	}

	var gamData GamConfigData
	if cfgPath != "" { gamData = parseGamConfig(cfgPath, *gamProfile) }

	if *adminEmail == "" && gamData.DefaultUser != "" { *adminEmail = gamData.DefaultUser }

	if isWizard { runWizard() }
	validateConfig()

	// --- DEBUG CONFIG ---
	if *debug {
		fmt.Println("--- DEBUG: ACTIVE CONFIGURATION ---")
		fmt.Printf("User(s):     %s\n", *targetUser)
		fmt.Printf("Destination: %s\n", *destEmail)
		fmt.Printf("Exclude OU:  %s\n", *excludeOU)
		fmt.Printf("Include OU:  %s\n", *includeOU)
		fmt.Printf("Raw Query:   %s\n", *query)
		fmt.Printf("Days Look:   %d\n", *daysLookback)
		fmt.Printf("Max Msgs:    %d\n", *maxMove)
		fmt.Printf("Workers:     %d\n", *concurrency)
		fmt.Printf("Dry Run:     %v\n", *dryRun)
		fmt.Println("-----------------------------------")
	}

	finalAdminUser = *adminEmail
	if finalAdminUser == "" { finalAdminUser = *destEmail }

	// Auth Setup
	authPath := resolveAuthPath(gamData.AuthJsonPath)
	credBytes, err := os.ReadFile(authPath)
	if err != nil { log.Fatalf("Error reading auth file: %v", err) }

	if *checkAccess {
		if *targetUser == "all" || *targetUser == "" {
			log.Fatal("Error: For --check-access, specify a user email with --user.")
		}
		performAccessCheck(context.Background(), credBytes, *targetUser)
		return
	}

	config, err := google.JWTConfigFromJSON(credBytes, gmail.MailGoogleComScope, admin.AdminDirectoryUserReadonlyScope)
	if err != nil { log.Fatalf("Auth config error: %v", err) }
	config.Subject = finalAdminUser

	proxyFunc := http.ProxyFromEnvironment
	if *proxyServer != "" {
		u, _ := url.Parse(*proxyServer)
		proxyFunc = http.ProxyURL(u)
	}
	tr := &http.Transport{Proxy: proxyFunc, TLSClientConfig: &tls.Config{InsecureSkipVerify: false}}
	httpClient := &http.Client{Transport: tr}
	ctx := context.WithValue(context.Background(), oauth2.HTTPClient, httpClient)

	// ===========================
	//    MODE: REVERT FROM LOG
	// ===========================
	if *revertFile != "" {
		handleRevertMode(ctx, config, *revertFile)
		return
	}

	// ===========================
	//    MODE: SCAN & MOVE
	// ===========================

	fmt.Println(">> Resolving Users...")
	
	dirStart := time.Now()
	users := resolveUsers(ctx, config, *targetUser)
	dirDuration := time.Since(dirStart)

	if len(users) == 0 { log.Fatal("Error: No users found to scan.") }
	fmt.Printf(">> Directory Listing Complete in: %v\n", dirDuration.Round(time.Millisecond))

	// --- SCAN TIMING START ---
	scanStart := time.Now()

	var (
		wg      sync.WaitGroup
		sem     = make(chan struct{}, *concurrency)
		results = make([]ScanResult, 0)
		mu      sync.Mutex
		total   = 0
		
		// Progress Counters					  
		scannedCount int32 = 0
		hitCount     int32 = 0
	)

	finalQuery := *query
	if *daysLookback > 0 {
		t := time.Now().AddDate(0, 0, -(*daysLookback))
		if !strings.Contains(strings.ToLower(finalQuery), "after:") {
			finalQuery = fmt.Sprintf("%s after:%s", finalQuery, t.Format("2006-01-02"))
		}
	}

	if *debug { fmt.Printf("[DEBUG] Computed Query: %s\n", finalQuery) }

	fmt.Println(">> Scanning mailboxes (including Spam/Trash)...")

	// --- SCAN PROGRESS MONITOR ---
	doneScanning := make(chan bool, 1) 
	scanUiDone := make(chan struct{})
	
	if !*debug {
		go func() {
			defer close(scanUiDone) // Signal when I am truly done
			ticker := time.NewTicker(200 * time.Millisecond)
			defer ticker.Stop()
			for {
				select {
				case <-doneScanning:
					fmt.Printf("\r>> Scan Complete. Checked: %d | Hits: %d                          \n", atomic.LoadInt32(&scannedCount), atomic.LoadInt32(&hitCount))
					return
				case <-ticker.C:
					fmt.Printf("\r   Scanning... Checked: %d | Hits: %d", atomic.LoadInt32(&scannedCount), atomic.LoadInt32(&hitCount))
				}
			}
		}()
	}

	for _, u := range users {
		if strings.EqualFold(u, *destEmail) { continue }
		wg.Add(1)
		sem <- struct{}{}
		go func(user string) {
			defer wg.Done()
			defer func() { <-sem }()
			defer atomic.AddInt32(&scannedCount, 1)

			if *debug { fmt.Printf("[DEBUG] Checking mailbox: %s\n", user) }

			uc := *config
			uc.Subject = user
			c := uc.Client(ctx)
			srv, err := gmail.NewService(ctx, option.WithHTTPClient(c))
			if err != nil {
				if *debug { fmt.Printf("[DEBUG] Client Fail %s: %v\n", user, err) }
				return
			}

			limit := int64(*maxMove)
			r, err := srv.Users.Messages.List("me").Q(finalQuery).IncludeSpamTrash(true).MaxResults(limit).Do()
			if err != nil {
				if *debug { fmt.Printf("[DEBUG] API List Failed for %s: %v\n", user, err) }
				return
			}

			if len(r.Messages) > 0 {
				if *debug { fmt.Printf("[HIT] %s: Found %d\n", user, len(r.Messages)) }
				var ids []string
				for _, m := range r.Messages { ids = append(ids, m.Id) }
				
				mu.Lock()
				results = append(results, ScanResult{UserEmail: user, MessageIDs: ids})
				total += len(ids)
				mu.Unlock()
				atomic.AddInt32(&hitCount, 1)
			}
		}(u)
	}
	wg.Wait()
	
	if !*debug { 
		doneScanning <- true 
		<-scanUiDone // Wait for UI to finish printing
	}
	scanDuration := time.Since(scanStart)

	// --- PRE-MOVE SUMMARY ---
	fmt.Println("\n===========================================")
	fmt.Println("             SCAN SUMMARY")
	fmt.Println("===========================================")
	readTime := dirDuration + scanDuration
	fmt.Printf(" Total Read Time:  %v (Dir: %v + Scan: %v)\n", 
		readTime.Round(time.Millisecond), 
		dirDuration.Round(time.Millisecond), 
		scanDuration.Round(time.Millisecond))
	fmt.Printf(" Users Scanned:    %d\n", len(users))
	fmt.Printf(" Inboxes Hit:      %d\n", len(results))
	fmt.Printf(" Total Messages:   %d (Includes Inbox/Spam/Trash)\n", total)
	fmt.Println("-------------------------------------------")

	if total > 0 {
		fmt.Println(" Top Targets (Most messages found):")
		sort.Slice(results, func(i, j int) bool { return len(results[i].MessageIDs) > len(results[j].MessageIDs) })
		for i, r := range results {
			if i >= 5 { break }
			fmt.Printf("   - %s: %d msg(s)\n", r.UserEmail, len(r.MessageIDs))
		}
	}
	fmt.Println("===========================================")
	fmt.Printf(">> Moving %d messages to %s.\n", total, *destEmail)

	if total == 0 { 
		fmt.Println(">> No messages matched the query. Exiting.")
		return
	}

	if !*force && !*dryRun {
		fmt.Print("Proceed? (yes/no): ")
		reader := bufio.NewReader(os.Stdin)
		in, _ := reader.ReadString('\n')
		if strings.TrimSpace(strings.ToLower(in)) != "yes" {
			fmt.Println("Aborted.")
			return
		}
		if *labelName == "" {
			fmt.Print(">> Optional: Enter label name for destination (or Press Enter to skip): ")
			lbl, _ := reader.ReadString('\n')
			*labelName = strings.TrimSpace(lbl)
		}
	}

	if *dryRun {
		fmt.Println("[DRY RUN] No changes made.")
		return
	}

	// --- START MOVE & FORENSICS ---
	initLog()

	fmt.Println(">> Moving Messages...")
	moveStart := time.Now()

	config.Subject = *destEmail
	dClient := config.Client(ctx)
	dSrv, err := gmail.NewService(ctx, option.WithHTTPClient(dClient))
	if err != nil { log.Fatalf("Destination client error: %v", err) }

	destLabelID := ""
	if *labelName != "" { destLabelID, _ = getOrCreateLabel(dSrv, "me", *labelName) }

	moveSem := make(chan struct{}, 8)
	var moveWg sync.WaitGroup

	// FORENSIC STATS CONTAINER						
	forensics := ForensicSummary{
		Senders:    make(map[string]int),
		Subjects:   make(map[string]int),
		MessageIDs: make(map[string]int),
		UserReadCounts: make(map[string]int),
	}
	var statsMu sync.Mutex

	// NEW: Move Progress Counters (2-Line Support)
	var (
		movedCount int32 = 0
		errorCount int32 = 0
		totalMsgs  int32 = int32(total)
		lastError  string
		errMutex   sync.Mutex
	)
	
	// --- MOVE PROGRESS MONITOR (2-Line Display) ---
	doneMoving := make(chan bool, 1)
	moveUiDone := make(chan struct{})

	if !*debug {
		go func() {
			defer close(moveUiDone) // Signal completion
			ticker := time.NewTicker(500 * time.Millisecond)
			defer ticker.Stop()
			
			// Print one initial newline to reserve space for the 2-line display
			fmt.Println() 

			render := func(final bool) {
				current := atomic.LoadInt32(&movedCount)
				errs := atomic.LoadInt32(&errorCount)
				
				percent := 0.0
				if totalMsgs > 0 { percent = float64(current) / float64(totalMsgs) * 100 }
				
				bars := int(percent / 5) 
				if bars > 20 { bars = 20 }
				visual := fmt.Sprintf("[%s%s]", strings.Repeat("=", bars), strings.Repeat(" ", 20-bars))
				
				errDisplay := " [Last Error: None]"
				errMutex.Lock()
				if lastError != "" {
					cleanErr := lastError
					if len(cleanErr) > 90 { cleanErr = cleanErr[:87] + "..." }
					errDisplay = fmt.Sprintf(" [Last Error: %s]", cleanErr)
				}
				errMutex.Unlock()
				
				// ANSI Escape Codes for 2-line display						   
				fmt.Printf("\033[1A\r>> Moving:    %s %.1f%% | Moved: %d/%d | Errors: %d\033[K\n", visual, percent, current, totalMsgs, errs)
				fmt.Printf("   %s\033[K", errDisplay)
			}

			for {
				select {
				case <-doneMoving:
					render(true)
					fmt.Println()
					return
				case <-ticker.C:
					render(false)
				}
			}
		}()
	}

	for _, res := range results {
		moveWg.Add(1)
		moveSem <- struct{}{}
		go func(r ScanResult) {
			defer moveWg.Done()
			defer func() { <-moveSem }()

			uc := *config
			uc.Subject = r.UserEmail
			c := uc.Client(ctx)
			uSrv, _ := gmail.NewService(ctx, option.WithHTTPClient(c))

			for _, id := range r.MessageIDs {
				stats, err := moveMessage(ctx, uSrv, dSrv, r.UserEmail, id, *destEmail, destLabelID)
				
				atomic.AddInt32(&movedCount, 1)

				if err == nil {
					statsMu.Lock()
					forensics.TotalMoves++
					
					// Stats Logic
					if stats.IsRead { 
						forensics.ReadCount++
						// NEW: Track which user read it
						if forensics.UserReadCounts == nil { forensics.UserReadCounts = make(map[string]int) }
						forensics.UserReadCounts[r.UserEmail]++					 
					} else { 
						forensics.UnreadCount++ 
					}
					
					if stats.IsSpam { forensics.SpamCount++ }
					if stats.IsTrash { forensics.TrashCount++ }
					if stats.Sender != "" { forensics.Senders[stats.Sender]++ }
					if stats.Subject != "" { forensics.Subjects[stats.Subject]++ }
					if stats.MessageID != "" { forensics.MessageIDs[stats.MessageID]++ }
					statsMu.Unlock()
				} else {
					atomic.AddInt32(&errorCount, 1)
					
					// Exception Logging
					reason := err.Error()
					if strings.Contains(reason, "404") || strings.Contains(strings.ToLower(reason), "not found") {
						reason = "Message missing (User likely deleted)"
					}
					
					logMoveException(r.UserEmail, id, reason)

					errMutex.Lock()
					lastError = fmt.Sprintf("%s: %s", r.UserEmail, reason)
					errMutex.Unlock()

					if *debug { fmt.Printf("\n[ERROR] Move Failed for %s: %v\n", r.UserEmail, err) }
				}
			}
		}(res)
	}
	moveWg.Wait()
	
	if !*debug { 
		doneMoving <- true 
		<-moveUiDone
	}
	
	moveDuration := time.Since(moveStart)
	totalDuration := time.Since(startTime)

	fmt.Println(">> Done.")
	
	// --- GENERATE FINAL REPORT ---
	var report strings.Builder
	
	line := func(s string) {
		fmt.Println(s)
		report.WriteString(s + "\n")
	}
	fline := func(format string, a ...interface{}) {
		s := fmt.Sprintf(format, a...)
		fmt.Print(s)
		report.WriteString(s)
	}

	line("\n===========================================")
	line("       POST-MOVE FORENSIC REPORT")
	line("===========================================")
	fline(" Messages Moved:   %d\n", forensics.TotalMoves)
	fline(" Status Breakdown: Read: %d | Unread: %d\n", forensics.ReadCount, forensics.UnreadCount)
	fline(" Location Found:   Spam: %d | Trash: %d\n", forensics.SpamCount, forensics.TrashCount)
	line("-------------------------------------------")

	printMap := func(title string, data map[string]int, topN int) {
		line(fmt.Sprintf(" %s:", title))
		type kv struct { Key string; Value int }
		var ss []kv
		for k, v := range data { ss = append(ss, kv{k, v}) }
		sort.Slice(ss, func(i, j int) bool { return ss[i].Value > ss[j].Value })
		
		count := 0
		for _, kv := range ss {
			if count >= topN { break }
			dispKey := kv.Key
			if len(dispKey) > 60 { dispKey = dispKey[:57] + "..." }
			fline("   [%d] %s\n", kv.Value, dispKey)
			count++
		}
		if len(ss) == 0 { line("   (No data)") }
	}

	printMap("Top Senders", forensics.Senders, 5)
	printMap("Top Subjects", forensics.Subjects, 5)
	printMap("Top Message-IDs", forensics.MessageIDs, 5)
	
	line("-------------------------------------------")
	printMap(fmt.Sprintf("Top %d Users with READ Messages (High Priority)", *topReadLimit), forensics.UserReadCounts, *topReadLimit)

	line("===========================================")
	fline(" Move Time:        %v\n", moveDuration.Round(time.Millisecond))
	fline(" Total Runtime:    %v\n", totalDuration.Round(time.Millisecond))
	line("===========================================")

	// SAVE REPORT TO FILE
	reportFilename := fmt.Sprintf("run_report_%s.txt", time.Now().Format("2006-01-02_150405"))
	err = os.WriteFile(reportFilename, []byte(report.String()), 0644)
	if err == nil {
		fmt.Printf("\n[INFO] Full report saved to: %s\n", reportFilename)
	}

	// NOTIFY ABOUT EXCEPTIONS
	if atomic.LoadInt32(&errorCount) > 0 {
		fmt.Printf("\n[!] %d items failed to move.\n", atomic.LoadInt32(&errorCount))
		if name := getExLogName(); name != "" {
			fmt.Printf("    See '%s' for list of missing/failed messages.\n", name)
		}
	}
}

// Helper to print map keys sorted by value
func printTopMap(title string, data map[string]int, topN int) {
	fmt.Printf(" %s:\n", title)
	type kv struct { Key string; Value int }
	var ss []kv
	for k, v := range data { ss = append(ss, kv{k, v}) }
	
	sort.Slice(ss, func(i, j int) bool { return ss[i].Value > ss[j].Value })
	
	count := 0
	for _, kv := range ss {
		if count >= topN { break }
		dispKey := kv.Key
		if len(dispKey) > 60 { dispKey = dispKey[:57] + "..." }
		fmt.Printf("   [%d] %s\n", kv.Value, dispKey)
		count++
	}
	if len(ss) == 0 { fmt.Println("   (No data)") }
}

func resolveUsers(ctx context.Context, config *jwt.Config, target string) []string {
	// If specific users are requested, we skip the directory lookup entirely (Fastest)
	if target != "all" {
		var users []string
		parts := strings.Split(target, ",")
		for _, p := range parts {
			if strings.TrimSpace(p) != "" { users = append(users, strings.TrimSpace(p)) }
		}
		return users
	}

	if *debug { fmt.Println("[DEBUG] Fetching full user list from directory...") }
	client := config.Client(ctx)
	srv, err := admin.NewService(ctx, option.WithHTTPClient(client))
	if err != nil { log.Fatalf("Admin Directory API error: %v", err) }

	var users []string
	activeCount, suspendedCount, excludedCount := 0, 0, 0

	// OPTIMIZATION 1: Remove .OrderBy("email") to reduce server-side processing time
	// OPTIMIZATION 2: Set .MaxResults(500) to minimize HTTP round-trips (Default is 100)
	err = srv.Users.List().Customer("my_customer").MaxResults(500).Pages(ctx, func(p *admin.Users) error {
		for _, u := range p.Users {
			// OU Filter
			skip := false
			
			// Exclude Logic
			if *excludeOU != "" {
				if strings.HasPrefix(strings.ToLower(u.OrgUnitPath), strings.ToLower(*excludeOU)) { skip = true }
			}
			
			// Include Logic
			if *includeOU != "" {
				// If it does NOT match, skip it
				if !strings.HasPrefix(strings.ToLower(u.OrgUnitPath), strings.ToLower(*includeOU)) { skip = true }
			}

			if skip {
				excludedCount++
				if *debug && excludedCount%100 == 0 { 
					fmt.Printf("[DEBUG] Skipped (OU) [%d total]: Example %s\n", excludedCount, u.OrgUnitPath) 
				}
				continue
			}

			if u.Suspended { suspendedCount++ } else { activeCount++ }
			

			users = append(users, u.PrimaryEmail)
		}
		return nil
	})
	
	if err != nil {
		log.Fatalf("Failed to fetch user directory. Error: %v", err)
	}

	// --- DIRECTORY SUMMARY (UPDATED: Removed Archived) ---
	fmt.Println("\n--- DIRECTORY SCOPE ---")
	fmt.Printf(" Total Scanned:   %d\n", activeCount + suspendedCount)
	fmt.Printf(" Active Users:    %d\n", activeCount)
	fmt.Printf(" Suspended:       %d (Included in scan)\n", suspendedCount)
	if *excludeOU != "" || *includeOU != "" {
		fmt.Printf(" OU Excluded:     %d (Skipped by filter)\n", excludedCount)
	}
	fmt.Println("-----------------------")

	return users
}

// ... (Rest of main.go: performAccessCheck, checkScope, printFixInstructions, handleRevertMode)
// --- IMPROVED ACCESS CHECK (DIAGNOSTIC MODE) ---
func performAccessCheck(ctx context.Context, authBytes []byte, userEmail string) {
	fmt.Println("--- PERMISSION CHECK ---")
	fmt.Printf("Testing access for user: %s\n", userEmail)

	var sa ServiceAccountFile
	if err := json.Unmarshal(authBytes, &sa); err != nil {
		log.Fatalf("Cannot parse auth file JSON: %v", err)
	}

	// STEP 1: Test Gmail Scope
	fmt.Print("1. Testing GMAIL Scope (https://mail.google.com/)... ")
	gmailOK := checkScope(authBytes, userEmail, gmail.MailGoogleComScope)
	if gmailOK {
		fmt.Println("OK")
	} else {
		fmt.Println("FAILED [!]")
	}

	// STEP 2: Test Directory Scope
	fmt.Print("2. Testing DIRECTORY Scope (admin.directory.user.readonly)... ")
	dirOK := checkScope(authBytes, userEmail, admin.AdminDirectoryUserReadonlyScope)
	if dirOK {
		fmt.Println("OK")
	} else {
		fmt.Println("FAILED [!]")
	}

	if gmailOK && dirOK {
		fmt.Println("\nSUCCESS! All systems go. The tool is authorized.")
		return
	}

	printFixInstructions(sa.ClientID)
}

func checkScope(authBytes []byte, user, scope string) bool {
	config, err := google.JWTConfigFromJSON(authBytes, scope)
	if err != nil {
		return false
	}
	config.Subject = user
	ts := config.TokenSource(context.Background())
	_, err = ts.Token()
	return err == nil
}

func printFixInstructions(clientId string) {
	fmt.Println("\n=========================================================================")
	fmt.Println("                       AUTHORIZATION REQUIRED")
	fmt.Println("=========================================================================")
	fmt.Println("This Service Account is missing Domain-Wide Delegation (DWD).")
	fmt.Println("Please follow the instructions below to update your scope in Google Admin for the workspace.")
	fmt.Println("")
	fmt.Println("ACTION REQUIRED: Grant API Access")
	fmt.Println("1. Go to: admin.google.com > Security > Access and data control > API Controls")
	fmt.Println("2. Click 'Manage Domain Wide Delegation' (at the bottom)")
	fmt.Println("3. Search the API Clients for your Client ID (found below)")
	fmt.Println("4. Edit the scope to ensure you have both scopes included (see above output for which one was likely missing)")
						
							
				   
														 
											   
		 
  
												
 

					
	fmt.Println("")
	fmt.Printf("   Client ID:  %s\n", clientId)
	fmt.Println("   Scopes:     https://mail.google.com/")
	fmt.Println("               https://www.googleapis.com/auth/admin.directory.user.readonly")
	fmt.Println("")
	fmt.Println("5. Click Authorize and wait a couple minutes before attempting the access-check again.")
	fmt.Println("=========================================================================")
						
								 
															
											
}

// --- REVERT LOGIC WITH THREAD SAFETY FIX ---
// --- REVERT LOGIC WITH PROGRESS BAR ---
func handleRevertMode(ctx context.Context, config *jwt.Config, csvPath string) {
	fmt.Printf(">> Reading Revert Log: %s\n", csvPath)
	entries, err := readLogForRevert(csvPath)
	if err != nil {
		log.Fatalf("Error reading log: %v", err)
	}

	if len(entries) == 0 {
		fmt.Println("No 'MOVED' records found in this log.")
		return
	}

	targetDest := entries[0].DestEmail

	fmt.Printf(">> Found %d messages to revert (From %s -> Original Users).\n", len(entries), targetDest)
	fmt.Print(">> Proceed? (yes/no): ")
	reader := bufio.NewReader(os.Stdin)
	input, _ := reader.ReadString('\n')
	if strings.TrimSpace(strings.ToLower(input)) != "yes" {
		fmt.Println("Aborted.")
		return
	}
	// Note: We removed the explicit initFailureLog() call here for Lazy Loading support

	fmt.Println(">> Starting Revert...")

	// Pre-initialize clients						  
	destClients := make(map[string]*gmail.Service)
	fmt.Println(">> Initializing API clients...")

	for _, entry := range entries {
		if _, exists := destClients[entry.DestEmail]; !exists {
			conf := *config
			conf.Subject = entry.DestEmail
			c := conf.Client(ctx)
			s, err := gmail.NewService(ctx, option.WithHTTPClient(c))
			if err != nil {
				fmt.Printf("[ERROR] Could not init client for %s: %v\n", entry.DestEmail, err)
				continue
			}
			destClients[entry.DestEmail] = s
		}
	}

	var wg sync.WaitGroup
	sem := make(chan struct{}, 10) // Limit concurrency to 10

	// Progress Counters
	var (
		revertedCount int32 = 0
		errorCount    int32 = 0
		totalReverts  int32 = int32(len(entries))
		lastError     string
		errMutex      sync.Mutex
	)

	// PROGRESS BAR GOROUTINE (Only if NOT debug)
	doneReverting := make(chan bool, 1)
	revertUiDone := make(chan struct{})

	if !*debug {
		go func() {
			defer close(revertUiDone)
			ticker := time.NewTicker(500 * time.Millisecond)
			defer ticker.Stop()
			
			// Print one initial newline to reserve space for the 2-line display
			fmt.Println() 

			// Helper function to render the 2-line display
			render := func(final bool) {
				current := atomic.LoadInt32(&revertedCount)
				errs := atomic.LoadInt32(&errorCount)
				
				// Calculate Percent
				percent := 0.0
				if totalReverts > 0 {
					percent = float64(current) / float64(totalReverts) * 100
				}
				
				// Build Bar
				bars := int(percent / 5) // 20 chars max
				if bars > 20 { bars = 20 }
				visual := fmt.Sprintf("[%s%s]", strings.Repeat("=", bars), strings.Repeat(" ", 20-bars))
				
				// Build Error String
				errDisplay := " [Last Error: None]"
				errMutex.Lock()
				if lastError != "" {
					// We can allow much longer messages now (e.g. 90 chars)
					cleanErr := lastError
					if len(cleanErr) > 90 { cleanErr = cleanErr[:87] + "..." }
					errDisplay = fmt.Sprintf(" [Last Error: %s]", cleanErr)
				}
				errMutex.Unlock()
				
				// ANSI ESCAPE CODES:
				// \033[1A = Move Cursor Up 1 Line
				// \r      = Move Cursor to Start of Line
				// \033[K  = Clear Line (Erase content to the right)
				
				// Line 1: Progress Bar
				fmt.Printf("\033[1A\r>> Reverting: %s %.1f%% | Restored: %d/%d | Failures: %d\033[K\n", visual, percent, current, totalReverts, errs)
				
				// Line 2: Error Message
				fmt.Printf("   %s\033[K", errDisplay)
			}

			for {
				select {
				case <-doneReverting:
					render(true)
					fmt.Println() // Final newline to lock it in
					return

				case <-ticker.C:
					render(false)
				}
			}
		}()
	}

	for _, entry := range entries {
		dSrv, ok := destClients[entry.DestEmail]
		if !ok {
			if *debug { fmt.Printf("[SKIP] No client for %s\n", entry.DestEmail) }
			atomic.AddInt32(&errorCount, 1)
			atomic.AddInt32(&revertedCount, 1) // Count as processed even if skipped
			// Log skipping as failure too
			logFailure(entry, fmt.Errorf("no client for %s", entry.DestEmail))
			continue
		}

		wg.Add(1)
		sem <- struct{}{}
		go func(e RevertEntry, destService *gmail.Service) {
			defer wg.Done()
			defer func() { <-sem }()

			uc := *config
			uc.Subject = e.OriginalUser
			c := uc.Client(ctx)
			uSrv, _ := gmail.NewService(ctx, option.WithHTTPClient(c))

			// Pass e.ThreadID and e.OriginalLabels
			err := revertMessage(ctx, destService, uSrv, e.OriginalUser, e.DestMsgID, e.OriginalStatus, e.ThreadID, e.OriginalLabels)
			
			atomic.AddInt32(&revertedCount, 1)

			if err != nil {
				atomic.AddInt32(&errorCount, 1)
				// Only print individual errors if in Debug mode to keep bar clean
				
				// 1. Update Last Error for Screen
				errMutex.Lock()
				lastError = err.Error()
				errMutex.Unlock()
				
				// 2. Log to Failure CSV
				logFailure(e, err)

				if *debug { fmt.Printf("\n[FAIL] Revert %s: %v\n", e.OriginalUser, err) }
			} else {
				if *debug { fmt.Printf("[OK] Restored to %s\n", e.OriginalUser) }
			}
		}(entry, dSrv)
	}
	wg.Wait()
	
	if !*debug { 
		doneReverting <- true 
		<-revertUiDone // Wait for UI to finish printing
	}
 
	fmt.Println(">> Revert Operations Finished.")
	if atomic.LoadInt32(&errorCount) > 0 {
		fmt.Printf("\n[!] %d items failed to revert.\n", atomic.LoadInt32(&errorCount))
		if name := getFailLogName(); name != "" {
			fmt.Printf("    Details logged to: %s\n", name)
			fmt.Printf("    To retry these specific items, run:\n")
			fmt.Printf("    go run . -revert \"%s\"\n", name)
		}
	}
}