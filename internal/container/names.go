package container

import "math/rand/v2"

// adjectives and surnames feed GenerateName, Docker style ("brave_turing").
var adjectives = [...]string{
	"admiring", "agitated", "amazing", "awesome", "blissful", "bold",
	"brave", "busy", "charming", "clever", "compassionate", "confident",
	"cool", "dazzling", "determined", "eager", "ecstatic", "elegant",
	"epic", "exciting", "fervent", "festive", "focused", "friendly",
	"frosty", "funny", "gallant", "gifted", "goofy", "gracious", "happy",
	"hopeful", "inspiring", "intelligent", "jolly", "jovial", "keen",
	"kind", "laughing", "loving", "lucid", "magical", "modest", "nice",
	"nifty", "nostalgic", "objective", "optimistic", "peaceful",
	"pensive", "practical", "priceless", "quirky", "quizzical",
	"relaxed", "serene", "sharp", "silly", "sleepy", "stoic", "sweet",
	"tender", "thirsty", "trusting", "upbeat", "vibrant", "vigilant",
	"wizardly", "wonderful", "youthful", "zealous", "zen",
}

var surnames = [...]string{
	"allen",      // Frances Allen, optimising compilers
	"babbage",    // Charles Babbage, the Analytical Engine
	"backus",     // John Backus, FORTRAN and BNF
	"bell",       // Gordon Bell, minicomputers
	"cerf",       // Vint Cerf, TCP/IP
	"conway",     // Lynn Conway, VLSI design
	"cray",       // Seymour Cray, supercomputers
	"diffie",     // Whitfield Diffie, public-key cryptography
	"dijkstra",   // Edsger Dijkstra, shortest paths and semaphores
	"engelbart",  // Douglas Engelbart, the mouse
	"feigenbaum", // Edward Feigenbaum, expert systems
	"goldberg",   // Adele Goldberg, Smalltalk
	"goldwasser", // Shafi Goldwasser, zero-knowledge proofs
	"hamilton",   // Margaret Hamilton, Apollo flight software
	"hellman",    // Martin Hellman, key exchange
	"hoare",      // Tony Hoare, quicksort and CSP
	"hopper",     // Grace Hopper, the first compiler
	"kahn",       // Bob Kahn, TCP/IP
	"kay",        // Alan Kay, object-oriented programming
	"kernighan",  // Brian Kernighan, AWK and the C book
	"knuth",      // Donald Knuth, The Art of Computer Programming
	"lamport",    // Leslie Lamport, distributed systems and LaTeX
	"lampson",    // Butler Lampson, personal computing
	"liskov",     // Barbara Liskov, data abstraction
	"lovelace",   // Ada Lovelace, the first program
	"mccarthy",   // John McCarthy, Lisp
	"mcilroy",    // Doug McIlroy, Unix pipes
	"milner",     // Robin Milner, ML and type inference
	"minsky",     // Marvin Minsky, artificial intelligence
	"neumann",    // John von Neumann, stored-program architecture
	"pike",       // Rob Pike, Plan 9 and Go
	"perlman",    // Radia Perlman, spanning tree protocol
	"rabin",      // Michael Rabin, nondeterministic automata
	"ritchie",    // Dennis Ritchie, C and Unix
	"rivest",     // Ron Rivest, RSA
	"shamir",     // Adi Shamir, RSA
	"shannon",    // Claude Shannon, information theory
	"stallman",   // Richard Stallman, GNU
	"sutherland", // Ivan Sutherland, Sketchpad
	"tarjan",     // Robert Tarjan, graph algorithms
	"thompson",   // Ken Thompson, Unix and Go
	"torvalds",   // Linus Torvalds, Linux
	"turing",     // Alan Turing, computability
	"valiant",    // Leslie Valiant, PAC learning
	"wilkes",     // Maurice Wilkes, EDSAC and microprogramming
	"wirth",      // Niklaus Wirth, Pascal
	"wozniak",    // Steve Wozniak, Apple I
	"yao",        // Andrew Yao, communication complexity
}

// GenerateName returns a random Docker-style name such as "brave_turing".
// Names are not guaranteed unique: Create reports ErrNameInUse on a clash.
func GenerateName() string {
	return adjectives[rand.IntN(len(adjectives))] + "_" + surnames[rand.IntN(len(surnames))]
}
