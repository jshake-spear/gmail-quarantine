package main

import (
	"context"
	"encoding/base64"
	"fmt"
	"net/mail"
	"strings"
	"time"

	"google.golang.org/api/gmail/v1"
)

// --- STATS STRUCTURE ---
type MessageStats struct {
	IsRead    bool
	IsSpam    bool
	IsTrash   bool
	Sender    string
	Subject   string
	MessageID string
}

// --- RETRY WRAPPER ---
type retriableFunc func() error

func withRetry(fn retriableFunc) error {
	maxRetries := 3
	for i := 0; i < maxRetries; i++ {
		err := fn()
		if err == nil {
			return nil
		}
		// Retry on Rate Limit (429) or Server Errors (500/503)
		if strings.Contains(err.Error(), "429") || strings.Contains(err.Error(), "500") || strings.Contains(err.Error(), "503") {
			if *debug {
				fmt.Printf("[RETRY] API Error (Attempt %d/%d): %v\n", i+1, maxRetries, err)
			}
			time.Sleep(time.Duration(i+1) * time.Second) // Linear Backoff (1s, 2s, 3s)
			continue
		}
		return err
	}
	return fmt.Errorf("max retries exceeded")
}

// --- GMAIL ACTIONS ---

func moveMessage(ctx context.Context, uClient, destClient *gmail.Service, userEmail, msgID, destEmail, destLabelID string) (MessageStats, error) {
	stats := MessageStats{}

	// 1. Fetch RAW Only (Optimization: Parses headers locally)
	var rawMsg *gmail.Message
	err := withRetry(func() error {
		var e error
		// Format("raw") returns the payload AND the LabelIds metadata														
		rawMsg, e = uClient.Users.Messages.Get("me", msgID).Format("raw").Do()
		return e
	})
	if err != nil {
		return stats, fmt.Errorf("fetch error: %v", err)
	}

	// 2. Local Parsing (Saves 1 API Call)
	// Decode the raw base64 content to parse headers
	decodedBytes, _ := base64.URLEncoding.DecodeString(rawMsg.Raw)
	if len(decodedBytes) == 0 {
		// Try RawURL encoding fallback
		decodedBytes, _ = base64.RawURLEncoding.DecodeString(rawMsg.Raw)
	}

	// Parse Headers using standard mail library
	if len(decodedBytes) > 0 {
		msg, err := mail.ReadMessage(strings.NewReader(string(decodedBytes)))
		if err == nil {
			stats.Subject = msg.Header.Get("Subject")
			stats.Sender = msg.Header.Get("From")
			stats.MessageID = msg.Header.Get("Message-ID")
			if *debug {
				// Debug: Confirm local parsing worked
				fmt.Printf("[DEBUG] Parsed Local: Subj='%s' From='%s'\n", stats.Subject, stats.Sender)
			}
		} else {
			if *debug { fmt.Printf("[DEBUG] Failed to parse headers locally for %s: %v\n", msgID, err) }
		}
	}

	// Extract Label Stats from the API response metadata
	stats.IsRead = true 
	labelStr := strings.Join(rawMsg.LabelIds, "|") 

	for _, lbl := range rawMsg.LabelIds {
		if lbl == "UNREAD" { stats.IsRead = false }
		if lbl == "SPAM" { stats.IsSpam = true }
		if lbl == "TRASH" { stats.IsTrash = true }
	}

	// 3. Insert to Destination (FIXED STATE LOGIC)
	// Start with INBOX
	destLabels := []string{"INBOX"}
	
	// Only append UNREAD if the original message was actually unread
	if !stats.IsRead {
		destLabels = append(destLabels, "UNREAD")
	}
	// 3. Insert to Destination
	insertMsg := &gmail.Message{
		Raw:          rawMsg.Raw,
		LabelIds:     destLabels,
		InternalDate: rawMsg.InternalDate,
	}
	// Add the optional Quarantine Label if configured
	if destLabelID != "" {
		insertMsg.LabelIds = append(insertMsg.LabelIds, destLabelID)
	}

	var inserted *gmail.Message
	err = withRetry(func() error {
		var e error
		inserted, e = destClient.Users.Messages.Insert("me", insertMsg).InternalDateSource("dateHeader").Do()
		return e
	})
	if err != nil {
		return stats, fmt.Errorf("insert failed: %v", err)
	}

	// 4. Delete Original
	err = withRetry(func() error {
		return uClient.Users.Messages.Delete("me", msgID).Do()
	})
	if err != nil {
		return stats, fmt.Errorf("delete failed: %v", err)
	}

	// 5. Log Action
	statusStr := "READ"
	if !stats.IsRead { statusStr = "UNREAD" }
	
	if *debug {
		fmt.Printf("[DEBUG] Moved %s -> Dest (New ID: %s)\n", msgID, inserted.Id)
	}

	logAction("MOVED", userEmail, msgID, inserted.Id, destEmail, rawMsg.InternalDate, statusStr, rawMsg.ThreadId, labelStr, nil)
	
	return stats, nil
}

// revertMessage: Keeps the Smart Fallback logic
func revertMessage(ctx context.Context, destClient, uClient *gmail.Service, originalUser, destMsgID, originalStatus, threadID, origLabels string) error {
	// 1. Fetch from Destination
	var content *gmail.Message
	err := withRetry(func() error {
		var e error
		content, e = destClient.Users.Messages.Get("me", destMsgID).Format("raw").Do()
		return e
	})
	if err != nil {
		return fmt.Errorf("msg content not found: %v", err)
	}

	// 2. Reconstruct Labels
	labelIds := []string{}
	if origLabels != "" {
		parts := strings.Split(origLabels, "|")
		for _, p := range parts {
			if strings.TrimSpace(p) != "" { labelIds = append(labelIds, strings.TrimSpace(p)) }
		}
	} else {
		labelIds = []string{"INBOX"}
		if originalStatus == "UNREAD" { labelIds = append(labelIds, "UNREAD") }
	}

	// 3. Prepare Insert
	raw, err := base64.RawURLEncoding.DecodeString(content.Raw)
	if err != nil {
		raw, _ = base64.URLEncoding.DecodeString(content.Raw)
	}

	insertMsg := &gmail.Message{
		Raw:          base64.URLEncoding.EncodeToString(raw),
		LabelIds:     labelIds,
		InternalDate: content.InternalDate,
		ThreadId:     threadID, 
	}

	// 4. Attempt Restore (Smart Fallback)
	err = withRetry(func() error {
		_, e := uClient.Users.Messages.Insert("me", insertMsg).InternalDateSource("dateHeader").Do()
		return e
	})

	// Fallback: If Thread Not Found (404), retry as new thread
	if err != nil && (strings.Contains(err.Error(), "404") || strings.Contains(err.Error(), "notFound")) && threadID != "" {
		if *debug {
			fmt.Printf("[DEBUG] Thread %s missing for %s. Retrying as new thread.\n", threadID, originalUser)
		}
		
		insertMsg.ThreadId = "" // Clear ID to force new thread
		err = withRetry(func() error {
			_, e := uClient.Users.Messages.Insert("me", insertMsg).InternalDateSource("dateHeader").Do()
			return e
		})
	}

	if err != nil {
		return fmt.Errorf("failed to restore to user: %v", err)
	}

	// 5. Delete from Destination
	_ = withRetry(func() error {
		return destClient.Users.Messages.Delete("me", destMsgID).Do()
	})
	
	if *debug {
		fmt.Printf("[DEBUG] Revert complete for %s\n", originalUser)
	}

	return nil
}

func getOrCreateLabel(srv *gmail.Service, user, name string) (string, error) {
	lList, err := srv.Users.Labels.List(user).Do()
	if err != nil { return "", err }
	for _, l := range lList.Labels {
		if strings.EqualFold(l.Name, name) { return l.Id, nil }
	}
	newLabel := &gmail.Label{Name: name, LabelListVisibility: "labelShow", MessageListVisibility: "show"}
	created, err := srv.Users.Labels.Create(user, newLabel).Do()
	if err != nil { return "", err }
	return created.Id, nil
}