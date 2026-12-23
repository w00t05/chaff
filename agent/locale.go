package main

import (
	"fmt"
	"math/rand"
	"strings"
)

// A locale is a believable national flavour for a fake customer: a pool of
// common given/surnames, mail domains (including the country's own ccTLD
// providers), and a phone formatter in that country's national format. The
// honeypot draws each record's locale from the install's weighted set, so a
// fake customer base reads like a real one - mostly one country, with the
// international spread a real service has - rather than uniformly US.
type locale struct {
	name    string // short id used by policy.honey_locales
	first   []string
	last    []string
	domains []string
	phone   func(r *rand.Rand) string
}

// Real, in-service US area codes - never 555 (the fiction prefix).
var usAreaCodes = []string{
	"212", "213", "312", "404", "415", "512", "617", "646", "702", "718",
	"737", "801", "857", "917", "305", "206", "503", "602", "303", "480",
	"469", "832", "713", "210", "408", "619", "720", "929", "984", "202",
}

func phoneUS(r *rand.Rand) string {
	ac := usAreaCodes[r.Intn(len(usAreaCodes))]
	exch := fmt.Sprintf("%d%02d", 2+r.Intn(8), r.Intn(100)) // NXX, first digit 2-9
	if exch == "555" {
		exch = "556"
	}
	return fmt.Sprintf("+1 (%s) %s-%04d", ac, exch, r.Intn(10000))
}
func phoneGB(r *rand.Rand) string {
	return fmt.Sprintf("+44 7%03d %06d", r.Intn(1000), r.Intn(1000000))
}
func phoneDE(r *rand.Rand) string {
	return fmt.Sprintf("+49 1%d%d %07d", 5+r.Intn(3), r.Intn(10), r.Intn(10000000)) // 15x/16x/17x mobile
}
func phoneFR(r *rand.Rand) string {
	return fmt.Sprintf("+33 6 %02d %02d %02d %02d", r.Intn(100), r.Intn(100), r.Intn(100), r.Intn(100))
}
func phoneES(r *rand.Rand) string {
	return fmt.Sprintf("+34 6%02d %03d %03d", r.Intn(100), r.Intn(1000), r.Intn(1000))
}
func phoneAU(r *rand.Rand) string {
	return fmt.Sprintf("+61 4%02d %03d %03d", r.Intn(100), r.Intn(1000), r.Intn(1000))
}

var localeTable = map[string]*locale{
	"us": {
		name:    "us",
		first:   []string{"James", "Mary", "Robert", "Patricia", "John", "Jennifer", "Michael", "Linda", "David", "Elizabeth", "William", "Susan", "Richard", "Jessica", "Joseph", "Sarah", "Thomas", "Karen", "Christopher", "Emily", "Daniel", "Ashley", "Matthew", "Michelle"},
		last:    []string{"Smith", "Johnson", "Williams", "Brown", "Jones", "Garcia", "Miller", "Davis", "Rodriguez", "Martinez", "Wilson", "Anderson", "Taylor", "Thomas", "Moore", "Jackson", "Martin", "Lee", "Thompson", "White", "Harris", "Clark", "Lewis", "Walker"},
		domains: []string{"gmail.com", "outlook.com", "yahoo.com", "icloud.com", "hotmail.com", "aol.com", "comcast.net", "me.com"},
		phone:   phoneUS,
	},
	"gb": {
		name:    "gb",
		first:   []string{"Oliver", "George", "Harry", "Jack", "Charlie", "Thomas", "Jacob", "Oscar", "William", "Noah", "Olivia", "Amelia", "Isla", "Emily", "Poppy", "Ava", "Isabella", "Sophie", "Grace", "Lily", "Freya", "Ella", "Daisy", "Harper"},
		last:    []string{"Smith", "Jones", "Taylor", "Brown", "Williams", "Wilson", "Johnson", "Davies", "Patel", "Robinson", "Wright", "Thompson", "Evans", "Walker", "White", "Roberts", "Green", "Hall", "Wood", "Clarke", "Jackson", "Wright", "Hughes", "Edwards"},
		domains: []string{"gmail.com", "outlook.com", "hotmail.co.uk", "yahoo.co.uk", "btinternet.com", "sky.com", "icloud.com", "live.co.uk"},
		phone:   phoneGB,
	},
	"de": {
		name:    "de",
		first:   []string{"Lukas", "Leon", "Jonas", "Finn", "Luca", "Paul", "Maximilian", "Felix", "Elias", "Noah", "Mia", "Emma", "Hannah", "Sofia", "Lina", "Lena", "Marie", "Laura", "Johanna", "Anna", "Jan", "Tim", "Clara", "Greta"},
		last:    []string{"Müller", "Schmidt", "Schneider", "Fischer", "Weber", "Meyer", "Wagner", "Becker", "Schulz", "Hoffmann", "Schäfer", "Koch", "Bauer", "Richter", "Klein", "Wolf", "Neumann", "Schwarz", "Braun", "Krüger", "Hofmann", "Zimmermann", "Hartmann", "Lange"},
		domains: []string{"gmail.com", "gmx.de", "web.de", "t-online.de", "yahoo.de", "outlook.de", "icloud.com", "freenet.de"},
		phone:   phoneDE,
	},
	"fr": {
		name:    "fr",
		first:   []string{"Louis", "Gabriel", "Jules", "Arthur", "Lucas", "Hugo", "Léo", "Nathan", "Raphaël", "Ethan", "Emma", "Léa", "Chloé", "Manon", "Camille", "Sarah", "Inès", "Jade", "Louise", "Alice", "Paul", "Tom", "Lina", "Rose"},
		last:    []string{"Martin", "Bernard", "Dubois", "Thomas", "Robert", "Richard", "Petit", "Durand", "Leroy", "Moreau", "Simon", "Laurent", "Lefebvre", "Michel", "Garcia", "David", "Bertrand", "Roux", "Vincent", "Fournier", "Morel", "Girard", "André", "Mercier"},
		domains: []string{"gmail.com", "orange.fr", "free.fr", "laposte.net", "sfr.fr", "outlook.fr", "yahoo.fr", "hotmail.fr"},
		phone:   phoneFR,
	},
	"es": {
		name:    "es",
		first:   []string{"Hugo", "Daniel", "Pablo", "Alejandro", "Álvaro", "Adrián", "David", "Mario", "Diego", "Javier", "Lucía", "Sofía", "María", "Martina", "Paula", "Daniela", "Valeria", "Alba", "Carla", "Sara", "Marcos", "Carlos", "Noa", "Julia"},
		last:    []string{"García", "Fernández", "González", "Rodríguez", "López", "Martínez", "Sánchez", "Pérez", "Gómez", "Martín", "Jiménez", "Ruiz", "Hernández", "Díaz", "Moreno", "Álvarez", "Romero", "Alonso", "Gutiérrez", "Navarro", "Torres", "Domínguez", "Vázquez", "Ramos"},
		domains: []string{"gmail.com", "hotmail.es", "yahoo.es", "outlook.es", "telefonica.net", "icloud.com", "hotmail.com", "live.com"},
		phone:   phoneES,
	},
	"au": {
		name:    "au",
		first:   []string{"Oliver", "Jack", "William", "Noah", "Thomas", "James", "Lucas", "Henry", "Charlie", "Leo", "Charlotte", "Olivia", "Amelia", "Mia", "Isla", "Grace", "Ava", "Chloe", "Ella", "Sophie", "Zoe", "Ruby", "Mason", "Ethan"},
		last:    []string{"Smith", "Jones", "Williams", "Brown", "Wilson", "Taylor", "Johnson", "White", "Martin", "Anderson", "Thompson", "Nguyen", "Ryan", "Walker", "Harris", "King", "Lee", "Robinson", "Kelly", "Campbell", "Murphy", "Hall", "Wright", "Clarke"},
		domains: []string{"gmail.com", "outlook.com", "bigpond.com", "yahoo.com.au", "icloud.com", "optusnet.com.au", "hotmail.com", "live.com.au"},
		phone:   phoneAU,
	},
}

// defaultLocaleNames is a believable English-dominant international mix (US
// heaviest, then UK/AU, a tail of continental Europe), weighted by repetition -
// the spread an ordinary online service's customer base shows.
var defaultLocaleNames = []string{"us", "us", "us", "us", "gb", "gb", "au", "de", "fr", "es"}

// resolveLocales maps policy.honey_locales names to locale profiles (weighted by
// repetition, so ["us","us","de"] is two-thirds US). Unknown names are skipped;
// an empty or all-unknown result falls back to the default mix.
func resolveLocales(names []string) []*locale {
	src := names
	if len(src) == 0 {
		src = defaultLocaleNames
	}
	var out []*locale
	for _, n := range src {
		if l := localeTable[strings.ToLower(strings.TrimSpace(n))]; l != nil {
			out = append(out, l)
		}
	}
	if len(out) == 0 {
		for _, n := range defaultLocaleNames {
			out = append(out, localeTable[n])
		}
	}
	return out
}

// asciiFold maps the common Latin-1 accented letters to ASCII so an accented
// name (Müller, José, Chloé) yields a valid, realistic email local-part.
var accentFold = strings.NewReplacer(
	"à", "a", "á", "a", "â", "a", "ä", "a", "ã", "a", "å", "a",
	"è", "e", "é", "e", "ê", "e", "ë", "e",
	"ì", "i", "í", "i", "î", "i", "ï", "i",
	"ò", "o", "ó", "o", "ô", "o", "ö", "o", "õ", "o",
	"ù", "u", "ú", "u", "û", "u", "ü", "u",
	"ñ", "n", "ç", "c", "ý", "y", "ÿ", "y", "ß", "ss",
)

func asciiFold(s string) string { return accentFold.Replace(strings.ToLower(s)) }
