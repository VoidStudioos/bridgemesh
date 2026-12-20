package notify

import (
	"bytes"
	"encoding/json"
	"fmt"
	"net/http"
	"time"
)

// Alert represents a tunnel state-change notification.
type Alert struct {
	Event     string    `json:"event"`
	TunnelID  string    `json:"tunnel_id"`
	Message   string    `json:"message"`
	Timestamp time.Time `json:"timestamp"`
}

// SendWebhook posts an Alert JSON payload to the given URL.
func SendWebhook(webhookURL string, a Alert) error {
	if webhookURL == "" {
		return nil
	}
	if a.Timestamp.IsZero() {
		a.Timestamp = time.Now()
	}
	body, err := json.Marshal(a)
	if err != nil {
		return err
	}
	client := &http.Client{Timeout: 5 * time.Second}
	resp, err := client.Post(webhookURL, "application/json", bytes.NewReader(body))
	if err != nil {
		return err
	}
	defer resp.Body.Close()
	if resp.StatusCode >= 300 {
		return fmt.Errorf("webhook returned status %d", resp.StatusCode)
	}
	return nil
}

// SendTelegram sends a plain text alert message using the Telegram Bot API.
func SendTelegram(botToken, chatID, text string) error {
	if botToken == "" || chatID == "" {
		return nil
	}
	endpoint := fmt.Sprintf("https://api.telegram.org/bot%s/sendMessage", botToken)
	body, _ := json.Marshal(map[string]string{
		"chat_id": chatID,
		"text":    text,
	})
	client := &http.Client{Timeout: 5 * time.Second}
	resp, err := client.Post(endpoint, "application/json", bytes.NewReader(body))
	if err != nil {
		return err
	}
	defer resp.Body.Close()
	if resp.StatusCode >= 300 {
		return fmt.Errorf("telegram returned status %d", resp.StatusCode)
	}
	return nil
}
