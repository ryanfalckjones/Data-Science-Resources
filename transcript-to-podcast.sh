#!/bin/zsh

set -euo pipefail

usage() {
    echo "Usage: $0 [-v voice] [-r rate] [-o output] <transcript_file>"
    echo ""
    echo "Options:"
    echo "  -v voice    macOS voice to use (default: Samantha)"
    echo "  -r rate     Speech rate in words per minute (default: 175)"
    echo "  -o output   Output file path (default: podcast.aiff)"
    echo "  -h          Show this help"
    echo ""
    echo "Examples:"
    echo "  $0 transcript.txt"
    echo "  $0 -v Daniel -r 160 -o episode1.aiff transcript.txt"
    echo "  $0 -v 'Samantha (Enhanced)' transcript.txt"
    echo ""
    echo "List available voices:  say -v '?'"
    exit 1
}

VOICE="Samantha"
RATE=175
OUTPUT="podcast.aiff"

while getopts "v:r:o:h" opt; do
    case $opt in
        v) VOICE="$OPTARG" ;;
        r) RATE="$OPTARG" ;;
        o) OUTPUT="$OPTARG" ;;
        h) usage ;;
        *) usage ;;
    esac
done
shift $((OPTIND - 1))

if [[ $# -lt 1 ]]; then
    echo "Error: transcript file required"
    usage
fi

TRANSCRIPT="$1"

if [[ ! -f "$TRANSCRIPT" ]]; then
    echo "Error: file not found: $TRANSCRIPT"
    exit 1
fi

echo "Voice:      $VOICE"
echo "Rate:       $RATE wpm"
echo "Transcript: $TRANSCRIPT"
echo "Output:     $OUTPUT"
echo ""
echo "Generating audio..."

say -v "$VOICE" -r "$RATE" -o "$OUTPUT" < "$TRANSCRIPT"

echo "Done: $OUTPUT ($(du -h "$OUTPUT" | cut -f1))"
