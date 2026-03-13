import os
import sys

def main(args):
  if len(args) == 4:
    print(args)
  else:
    print("Usage: [text] [word] [word]")

  str = args[1]
  word1 = args[2]
  word2 = args[3]

  loop = 0
  while loop < 26:
    l = []
    for c in str:
      if c.isalpha():
        n = c.upper()
        value = ord(n)
        valueA = ord("A")
        value = ((value - valueA + loop) % 26) + valueA
        n = chr(value)
        l.append(n)

    currentAttempt = "".join(l)

    if word1.upper() in currentAttempt.upper() or word2.upper() in currentAttempt.upper():
      print(currentAttempt)
      key = (26 - loop) % 26
      print(chr(key + ord("A")))
      break
    loop += 1

if __name__ == "__main__":
    main(sys.argv)