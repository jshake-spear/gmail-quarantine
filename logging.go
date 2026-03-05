package main

import (
	"encoding/csv"
	"fmt"
	"os"
	"strconv"
	"sync"
	"time"
)

// --- GLOBAL LOGGING VARIABLES ---
var (
	// Main Transaction Log
	csvMutex  sync.Mutex
	csvFile   *os.File
	csvWriter *csv.Writer

	// Revert Failure Log (Lazy Loaded)
	failMutex   sync.Mutex
	failFile    *os.File
	failWriter  *csv.Writer
	failLogName string

	// Move Exception Log (Lazy Loaded)
	exMutex   sync.Mutex
	exFile    *os.File
	exWriter  *csv.Writer
	exLogName string
)

// --- MAIN TRANSACTION LOG ---

func initLog() {
	if csvWriter != nil { return }

	filename := fmt.Sprintf("quarantine_log_%s.csv", time.Now().Format("2006-01-02_150405"))
	f, err := os.Create(filename)
	if err != nil {
		fmt.Printf("Warning: Could not create log file: %v\n", err)
		return
	}
	csvFile = f
	csvWriter = csv.NewWriter(f)
	
	// Columns: Added ThreadID and OrigLabels for v2.0
	_ = csvWriter.Write([]string{
		"Timestamp", "Action", "User", "OrigMsgID", "DestMsgID", "DestEmail", 
		"InternalDate", "Status", "ThreadID", "OrigLabels", "Error",
	})
	csvWriter.Flush()
	fmt.Printf(">> Logging actions to: %s\n", filename)
}

func logAction(action, user, origID, destID, destEmail string, internalDate int64, status, threadID, labels string, errVal error) {
	csvMutex.Lock()
	defer csvMutex.Unlock()

	if csvWriter == nil { return }

	timestamp := time.Now().Format(time.RFC3339)
	errStr := ""
	if errVal != nil { errStr = errVal.Error() }
	
	dateStr := strconv.FormatInt(internalDate, 10)

	_ = csvWriter.Write([]string{
		timestamp, action, user, origID, destID, destEmail, dateStr, status, threadID, labels, errStr,
	})
	csvWriter.Flush()
}

// --- REVERT FAILURE LOG (LAZY LOADED) ---

func ensureFailLog() {
	if failWriter != nil { return }
	
	failLogName = fmt.Sprintf("revert_failures_%s.csv", time.Now().Format("2006-01-02_150405"))
	f, err := os.Create(failLogName)
	if err != nil {
		fmt.Printf("Warning: Could not create failure log: %v\n", err)
		return
	}
	failFile = f
	failWriter = csv.NewWriter(f)

	// Write headers compatible with readLogForRevert
	_ = failWriter.Write([]string{
		"Timestamp", "Action", "User", "DestMsgID", "DestEmail", "Status", "ThreadID", "OrigLabels", "Error",
	})
	failWriter.Flush()
}

func logFailure(e RevertEntry, errVal error) {
	failMutex.Lock()
	defer failMutex.Unlock()

	ensureFailLog() // Auto-create file if needed
	if failWriter == nil { return }

	timestamp := time.Now().Format(time.RFC3339)
	errStr := ""
	if errVal != nil { errStr = errVal.Error() }

	_ = failWriter.Write([]string{
		timestamp, "MOVED", e.OriginalUser, e.DestMsgID, e.DestEmail, e.OriginalStatus, e.ThreadID, e.OriginalLabels, errStr,
	})
	failWriter.Flush()
}

// --- MOVE EXCEPTION LOG (LAZY LOADED) ---

func ensureExceptionLog() {
	if exWriter != nil { return }

	exLogName = fmt.Sprintf("move_exceptions_%s.csv", time.Now().Format("2006-01-02_150405"))
	f, err := os.Create(exLogName)
	if err != nil {
		fmt.Printf("Warning: Could not create exception log: %v\n", err)
		return
	}
	exFile = f
	exWriter = csv.NewWriter(f)

	_ = exWriter.Write([]string{"Timestamp", "User", "MessageID", "ErrorReason"})
	exWriter.Flush()
}

func logMoveException(user, msgID, reason string) {
	exMutex.Lock()
	defer exMutex.Unlock()

	ensureExceptionLog() // Auto-create file if needed
	if exWriter == nil { return }

	timestamp := time.Now().Format(time.RFC3339)
	_ = exWriter.Write([]string{timestamp, user, msgID, reason})
	exWriter.Flush()
}

// --- HELPERS ---

func getFailLogName() string { return failLogName }
func getExLogName() string { return exLogName }

func closeLog() {
	// Close Main Log
	if csvWriter != nil { csvWriter.Flush() }
	if csvFile != nil { csvFile.Close() }
	
	// Close Failure Log
	if failWriter != nil { failWriter.Flush() }
	if failFile != nil { failFile.Close() }

	// Close Exception Log
	if exWriter != nil { exWriter.Flush() }
	if exFile != nil { exFile.Close() }
}

// --- REVERT READING LOGIC ---

type RevertEntry struct {
	OriginalUser   string
	DestMsgID      string
	DestEmail      string
	OriginalStatus string
	ThreadID       string 
	OriginalLabels string 
}

func readLogForRevert(path string) ([]RevertEntry, error) {
	f, err := os.Open(path)
	if err != nil { return nil, err }
	defer f.Close()

	reader := csv.NewReader(f)
	records, err := reader.ReadAll()
	if err != nil { return nil, err }

	var entries []RevertEntry
	if len(records) < 1 { return nil, fmt.Errorf("empty log file") }
	
	header := records[0]
	colMap := make(map[string]int)
	for i, h := range header { colMap[h] = i }

	if _, ok := colMap["User"]; !ok { return nil, fmt.Errorf("missing User column") }
	if _, ok := colMap["DestMsgID"]; !ok { return nil, fmt.Errorf("missing DestMsgID column") }

	for i := 1; i < len(records); i++ {
		row := records[i]
		
		// Filter: Only revert "MOVED" actions
		if idx, ok := colMap["Action"]; ok && row[idx] != "MOVED" { continue }
		
		destID := row[colMap["DestMsgID"]]
		if destID == "" { continue }

		ent := RevertEntry{
			OriginalUser: row[colMap["User"]],
			DestMsgID:    destID,
		}
		if idx, ok := colMap["DestEmail"]; ok { ent.DestEmail = row[idx] }
		if idx, ok := colMap["Status"]; ok { ent.OriginalStatus = row[idx] }
		if idx, ok := colMap["ThreadID"]; ok { ent.ThreadID = row[idx] } 
		if idx, ok := colMap["OrigLabels"]; ok { ent.OriginalLabels = row[idx] } 

		entries = append(entries, ent)
	}
	return entries, nil
}