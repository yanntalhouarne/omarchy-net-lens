import QtQuick

// Safe plain-text wrapper to prevent HTML/rich-text injection from hostnames, interface names, or DNS entries.
Text {
  textFormat: Text.PlainText
}
