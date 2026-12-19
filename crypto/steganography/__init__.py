"""Phase 7 tools (implemented): image_stego (LSB).

Workflows per the project requirement:
1. --msg only          -> auto-generate a noise cover image and embed (message-to-image)
2. --msg --image X.png -> hide the message inside the provided image
3. neither             -> interactively ask for a cover path (blank = generate)
"""