package banner

import "fmt"

// PrintBanner prints the ASCII banner
func PrintBanner() {
    fmt.Println(`
 __        __   _      ____              _             
 \ \      / /__| |__  | __ )  ___   ___ | | _____ _ __ 
  \ \ /\ / / _ \ '_ \ |  _ \ / _ \ / _ \| |/ / _ \ '__|
   \ V  V /  __/ |_) || |_) | (_) | (_) |   <  __/ |   
    \_/\_/ \___|_.__/ |____/ \___/ \___/|_|\_\___|_|   
                                                      
                Web Turbo Scanner
    `)
}
