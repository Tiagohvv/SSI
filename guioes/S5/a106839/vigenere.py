import os
import sys

def main(args):
  if len(args) == 4:
    pass
  else:
    print("Usage: python3 vigenere.py [enc/dec] [key] [text]")
    return

  mode = args[1]
  key = args[2].upper()
  text = args[3]

  finalString = process(mode, key, text)
  print(finalString)

def process(mode, key, text):
  l = []
  keyIndex = 0
  
  for c in text:
    if c.isalpha():
      n = c.upper()
      value = ord(n)
      valueA = ord("A")
      
      # Get the shift from the key character
      shift = ord(key[keyIndex % len(key)]) - valueA
      
      if mode == "enc":
        value = ((value - valueA + shift) % 26) + valueA
      elif mode == "dec":
        value = ((value - valueA - shift) % 26) + valueA
      
      n = chr(value)
      l.append(n)
      
      # Only increment keyIndex for alphabetic characters
      keyIndex += 1
    else:
      # Keep non-alphabetic characters as they are
      l.append(c)
      
  return "".join(l)

if __name__ == "__main__":
  main(sys.argv)
