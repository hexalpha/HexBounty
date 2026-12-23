import { cn } from '@/lib/utils';

interface LogoProps extends React.SVGProps<SVGSVGElement> {
    className?: string;
}

function Logo({ className, ...props }: LogoProps) {
    return (
        <svg
            aria-label="HexBounty"
            className={cn(className)}
            fill="none"
            role="img"
            style={{ color: '#ef233c' }}
            viewBox="0 0 160 160"
            xmlns="http://www.w3.org/2000/svg"
            {...props}
        >
            <path
                d="M80 10L139 44V116L80 150L21 116V44L80 10Z"
                stroke="currentColor"
                strokeLinejoin="round"
                strokeWidth="8"
            />
            <path
                d="M80 38V122M38 80H122"
                stroke="currentColor"
                strokeLinecap="round"
                strokeWidth="8"
            />
            <circle
                cx="80"
                cy="80"
                fill="currentColor"
                r="23"
            />
            <circle
                cx="80"
                cy="80"
                fill="var(--background)"
                r="8"
            />
        </svg>
    );
}

export default Logo;
