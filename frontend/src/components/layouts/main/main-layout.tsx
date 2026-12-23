import { Outlet } from 'react-router-dom';

import { MainSidebar } from '@/components/layouts/main/main-sidebar';
import { SidebarInset, SidebarProvider } from '@/components/ui/sidebar';
import ProductHeader from '@/pages/product/product-header';

function MainLayout() {
    return (
        <SidebarProvider>
            <MainSidebar />
            <SidebarInset className="hex-product-shell min-w-0">
                <ProductHeader />
                <Outlet />
            </SidebarInset>
        </SidebarProvider>
    );
}

export default MainLayout;
