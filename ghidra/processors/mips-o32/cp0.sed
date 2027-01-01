# mips64fp32.pspec makes the CP0 registers volatile, and naming one as an operand would read it.
/^:mtc0 /,/^}/s/setCopReg(.*)/RD0 = sext(RTsrc:$(SIZETO4))/
/^:tlb[prw]/,/^}/{
    /Lo[01] =\|PageMask =/d
    s/\(EntryHi\|Index\) = TLB/TLB/
    s/\(TLB_[A-Za-z_]*\)(.*)/\1(0:4)/
}
